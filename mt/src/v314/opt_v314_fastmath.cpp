#include "opt_v314_fastmath.h"
#include "../hook.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <emmintrin.h>
#include <intrin.h>
#include <windows.h>

namespace mts::v314 {

// ============================================================================
// Pure Mathematical & Stateless PRNG Helpers
// ============================================================================

uint32_t crandom_eval_exact(uint32_t seed, uint32_t counter) {
    // Exact bit-for-bit match of Stellaris v3.14 0x0166f7a9..0x0166f7fa (CRandom::GenerateBatch).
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

int64_t fixed_mul_exact(int64_t a, int64_t b) {
    constexpr uint64_t kMulOff  = 0xb504f333ULL;   // 3,037,000,499
    constexpr uint64_t kMulSpan = 0x16a09e666ULL;  // 2 * kMulOff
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
    constexpr uint64_t kDivOff  = 0x53e2d6238da3ULL; // 92,233,720,368,547
    constexpr uint64_t kDivSpan = 0xa7c5ac471b46ULL; // 2 * kDivOff
    if ((static_cast<uint64_t>(num) + kDivOff) <= kDivSpan) {
        return (num * kFixedScale) / den;
    }
    const int64_t abs_den = (den < 0) ? -den : den;
    if (abs_den >= 0x2540be400LL) { // 10,000,000,000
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
    const int64_t shifted = static_cast<int64_t>(
        static_cast<uint64_t>(angle) + static_cast<uint64_t>(kFixedPiHalfMax));
    return fixed_sin_lut(shifted, lut);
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
    if (diff == 0 && max_turn >= 0) {
        return 0;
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

// ============================================================================
// Audited Signatures & Verification Descriptor Table (compatible w/ verify_all.py)
// ============================================================================
namespace {

// 4 verified v3.14 hook prologues (all pdata=True, clean 5B stolen, 0 short branches/rets)
constexpr uint8_t kSigSinQuarterTurn[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigSin[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x57, 0x48, 0x83, 0xec, 0x20, 0x4c, 0x8b
};
constexpr uint8_t kSigCos[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x57, 0x48, 0x83, 0xec, 0x20, 0x4c, 0x8b
};
constexpr uint8_t kSigUpdateShipParallel[12] = {
    0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41
};

constexpr FastmathHookVerifyEntry kFastmathVerifyTable[] = {
    { "Sin_QuarterTurn",    fastmath_rva::kSinQuarterTurn,    kSigSinQuarterTurn,    sizeof(kSigSinQuarterTurn),    false },
    { "Sin",                fastmath_rva::kSin,               kSigSin,               sizeof(kSigSin),               false },
    { "Cos",                fastmath_rva::kCos,               kSigCos,               sizeof(kSigCos),               false },
    { "UpdateShipParallel", fastmath_rva::kUpdateShipParallel, kSigUpdateShipParallel, sizeof(kSigUpdateShipParallel), false },
};

// ============================================================================
// Function Pointer Typedefs for Audited v3.14 Routines
// ============================================================================
using SinQuarterFn        = int64_t* (__fastcall*)(int64_t* out, const int64_t* in);
using SinCosFn            = int64_t* (__fastcall*)(const int64_t* in, int64_t* out);
using UpdateShipParFn     = void     (__fastcall*)(void* game_state, int32_t num_chunks);

using ShipMicroParBodyFn  = void     (__fastcall*)(uint8_t* ship, uint32_t rng);
using GetDebugTrackerFn   = void*    (__fastcall*)();
using FlushDebugTrackerFn = void     (__fastcall*)(void* tracker);
using DbgTrackerLogRngFn  = void     (__fastcall*)(const char* file, int32_t line, const char* fmt, int32_t count, uint32_t last_val);
using CRandomGenBatchFn   = void     (__fastcall*)(const char* file, int32_t line, uint32_t* out, uint32_t count);

// ============================================================================
// Zero-Contention 128B-Padded Per-Thread Telemetry Counters
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(128) FastmathTlsCounters {
    uint64_t sin_quarter_lut_hits  = 0;
    uint64_t sin_quarter_fallbacks = 0;
    uint64_t sin_lut_hits          = 0;
    uint64_t cos_lut_hits          = 0;
};
#pragma warning(pop)
static_assert(sizeof(FastmathTlsCounters) == 128, "FastmathTlsCounters must span exact 128B");

constexpr uint32_t kMaxCounterThreads = 256u;

// ============================================================================
// Persistent CCD0-Pinned CreateThread Worker Pool (valid PE .tls, 0% idle CPU)
// ============================================================================
class FastmathWorkerPool {
public:
    static constexpr uint32_t kMaxWorkers = 8u;

    using WorkFn = void (*)(uint32_t tid, uint32_t nthreads, void* user_ctx);

    void configure(uint32_t desired_total, bool pin_vcache, uint64_t vcache_mask) {
        if (desired_total < 1u) desired_total = 1u;
        if (desired_total > kMaxWorkers) desired_total = kMaxWorkers;
        total_threads_ = desired_total;
        pin_vcache_    = pin_vcache;
        vcache_mask_   = vcache_mask;
    }

    uint32_t total_threads() const { return total_threads_; }

    void dispatch(WorkFn fn, void* user_ctx) {
        if (total_threads_ <= 1u) {
            fn(0u, 1u, user_ctx);
            return;
        }
        ensure_started();
        if (bg_count_ == 0u) {
            fn(0u, 1u, user_ctx);
            return;
        }

        const uint32_t nt = bg_count_ + 1u;
        cur_fn_  = fn;
        cur_ctx_ = user_ctx;
        pending_ = static_cast<LONG>(bg_count_);
        _ReadWriteBarrier();

        AcquireSRWLockExclusive(&lock_);
        ++epoch_;
        ReleaseSRWLockExclusive(&lock_);
        WakeAllConditionVariable(&cv_work_);

        fn(0u, nt, user_ctx);

        uint32_t spins = 0;
        while (InterlockedCompareExchange(&pending_, 0, 0) > 0) {
            if (spins < 4096u) {
                _mm_pause();
                ++spins;
            } else {
                SwitchToThread();
            }
        }
    }

    void shutdown(bool process_terminating) {
        if (!started_) return;
        if (process_terminating) {
            started_  = false;
            bg_count_ = 0;
            return;
        }
        AcquireSRWLockExclusive(&lock_);
        stop_ = true;
        ++epoch_;
        ReleaseSRWLockExclusive(&lock_);
        WakeAllConditionVariable(&cv_work_);

        if (bg_count_ > 0u) {
            WaitForMultipleObjects(bg_count_, handles_, TRUE, 5000u);
            for (uint32_t i = 0; i < bg_count_; ++i) {
                if (handles_[i]) {
                    CloseHandle(handles_[i]);
                    handles_[i] = nullptr;
                }
            }
        }
        bg_count_ = 0;
        started_  = false;
        stop_     = false;
    }

private:
    struct WorkerArg {
        FastmathWorkerPool* pool;
        uint32_t            idx;
    };

    void ensure_started() {
        if (started_) return;
        InitializeSRWLock(&lock_);
        InitializeConditionVariable(&cv_work_);
        stop_  = false;
        epoch_ = 0;

        const uint32_t want_bg = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
        uint32_t created = 0;
        for (uint32_t i = 0; i < want_bg; ++i) {
            args_[i].pool = this;
            args_[i].idx  = i + 1u;
            HANDLE h = CreateThread(nullptr, 0, &worker_entry, &args_[i], 0, nullptr);
            if (h != nullptr) {
                handles_[created] = h;
                if (pin_vcache_ && vcache_mask_ != 0) {
                    SetThreadAffinityMask(handles_[created], static_cast<DWORD_PTR>(vcache_mask_));
                }
                ++created;
            }
        }
        bg_count_ = created;
        started_  = true;
    }

    static DWORD WINAPI worker_entry(LPVOID p) {
        auto* arg = static_cast<WorkerArg*>(p);
        arg->pool->worker_loop(arg->idx);
        return 0;
    }

    void worker_loop(uint32_t my_idx) {
        uint64_t seen_epoch = 0;
        for (;;) {
            if (seen_epoch == epoch_ && !stop_) {
                AcquireSRWLockExclusive(&lock_);
                while (seen_epoch == epoch_ && !stop_) {
                    SleepConditionVariableSRW(&cv_work_, &lock_, INFINITE, 0);
                }
                ReleaseSRWLockExclusive(&lock_);
            }
            if (stop_) return;
            seen_epoch = epoch_;
            WorkFn fn  = cur_fn_;
            void*  ctx = cur_ctx_;
            const uint32_t nt = bg_count_ + 1u;
            if (fn) {
                fn(my_idx, nt, ctx);
            }
            InterlockedDecrement(&pending_);
        }
    }

    SRWLOCK            lock_          = SRWLOCK_INIT;
    CONDITION_VARIABLE cv_work_       = CONDITION_VARIABLE_INIT;
    volatile uint64_t  epoch_         = 0;
    volatile bool      stop_          = false;
    volatile LONG      pending_       = 0;
    WorkFn             cur_fn_        = nullptr;
    void*              cur_ctx_       = nullptr;
    uint32_t           total_threads_ = 1u;
    uint32_t           bg_count_      = 0u;
    bool               started_       = false;
    bool               pin_vcache_    = false;
    uint64_t           vcache_mask_   = 0;
    HANDLE             handles_[kMaxWorkers] = {};
    WorkerArg          args_[kMaxWorkers]    = {};
};

// ============================================================================
// Module Global State
// ============================================================================
struct FastmathState {
    uintptr_t exe_base            = 0;
    MtLogFn   log_fn              = nullptr;
    bool      enabled             = false;
    bool      installed           = false;
    uint32_t  hooks_ok            = 0;
    uint32_t  hooks_failed        = 0;
    bool      feat_trig           = false;
    bool      feat_shippar        = false;
    uint64_t  verify_limit        = 0;

    // Relocated trampolines
    SinQuarterFn        orig_sin_quarter    = nullptr;
    SinCosFn            orig_sin            = nullptr;
    SinCosFn            orig_cos            = nullptr;
    UpdateShipParFn     orig_update_shippar = nullptr;

    // Direct internal Stellaris v3.14 helpers
    ShipMicroParBodyFn  fn_ship_par_body     = nullptr;
    GetDebugTrackerFn   fn_get_dbg_tracker   = nullptr;
    FlushDebugTrackerFn fn_flush_dbg_tracker = nullptr;
    DbgTrackerLogRngFn  fn_dbg_tracker_log   = nullptr;
    CRandomGenBatchFn   fn_crandom_gen_batch = nullptr;

    // 157,081-entry exact quarter-turn sine LUT (613 KiB, L3-resident)
    int32_t*            sin_lut = nullptr;

    // Worker pool for parallel ship combat updates
    FastmathWorkerPool  pool;

    // Zero-contention per-thread counter table
    DWORD                tls_idx      = TLS_OUT_OF_INDEXES;
    bool                 fast_teb_tls = false;
    volatile LONG        tls_count    = 0;
    FastmathTlsCounters* tls_slots    = nullptr;

    // Main-thread counters (updated only on main thread inside UpdateShipParallel)
    uint64_t shippar_calls            = 0;
    uint64_t shippar_rng_o1_skipped   = 0;
    uint64_t shippar_ships_combat_ran = 0;
    uint64_t shippar_ships_ooc_skip   = 0;
    uint64_t shippar_fallbacks        = 0;
    uint64_t verify_sin_mismatches    = 0;
    uint64_t verify_rng_checked       = 0;
    uint64_t verify_rng_mismatches    = 0;
};

FastmathState g_fm{};

constexpr size_t kTebTlsSlotsOffset = 0x1480u;

inline FastmathTlsCounters* get_fm_tls_counters() {
    if (g_fm.fast_teb_tls) {
        auto* c = reinterpret_cast<FastmathTlsCounters*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_fm.tls_idx * 8u)));
        if (c) return c;
    }
    if (g_fm.tls_idx == TLS_OUT_OF_INDEXES || !g_fm.tls_slots) return nullptr;
    const DWORD gle = GetLastError();
    auto* c = static_cast<FastmathTlsCounters*>(TlsGetValue(g_fm.tls_idx));
    if (c) {
        SetLastError(gle);
        return c;
    }
    const LONG slot = InterlockedIncrement(&g_fm.tls_count) - 1;
    if (slot >= 0 && static_cast<uint32_t>(slot) < kMaxCounterThreads) {
        c = &g_fm.tls_slots[slot];
        TlsSetValue(g_fm.tls_idx, c);
        SetLastError(gle);
        return c;
    }
    SetLastError(gle);
    return nullptr;
}

// ============================================================================
// Verified v3.14 Entity Pool & Combat Checks
// ============================================================================
inline uint8_t* resolve_fleet_fast(const uint8_t* pool, uint8_t* null_fleet, uint32_t handle) {
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
            const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
            uint8_t* obj = const_cast<uint8_t*>(slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + 0x20) == handle) {
                return obj;
            }
        }
    }
    return null_fleet;
}

inline bool is_fleet_in_combat_v314(const uint8_t* fleet) {
    // Verified in CShip::MicroUpdateParallel (0x00a5bc54..0x00a5bc78):
    //   rbx = fleet + 0x668
    //   combat_fleet = [fleet + 0x6f8] ([rbx + 0x90])
    //   [combat_fleet + 0x234] != 0 && [fleet + 0x684] ([rbx + 0x1c]) != 0
    const uint8_t* combat_fleet = *reinterpret_cast<const uint8_t* const*>(fleet + 0x6f8);
    if (!combat_fleet) return false;
    if (*reinterpret_cast<const int32_t*>(combat_fleet + 0x234) == 0) return false;
    return (*reinterpret_cast<const int32_t*>(fleet + 0x684) != 0);
}

// ============================================================================
// Detour 1-3: CFixedPoint::Sin_QuarterTurn, Sin, Cos O(1) LUT
// ============================================================================
int64_t* __fastcall detour_sin_quarter(int64_t* out, const int64_t* in) {
    const int64_t x = *in;
    if (static_cast<uint64_t>(x) <= static_cast<uint64_t>(kFixedPiHalfMax)) {
        *out = static_cast<int64_t>(g_fm.sin_lut[static_cast<size_t>(x)]);
        if (auto* c = get_fm_tls_counters()) ++c->sin_quarter_lut_hits;
        return out;
    }
    if (auto* c = get_fm_tls_counters()) ++c->sin_quarter_fallbacks;
    return g_fm.orig_sin_quarter(out, in);
}

int64_t* __fastcall detour_sin(const int64_t* in, int64_t* out) {
    *out = fixed_sin_lut(*in, g_fm.sin_lut);
    if (auto* c = get_fm_tls_counters()) ++c->sin_lut_hits;
    return out;
}

int64_t* __fastcall detour_cos(const int64_t* in, int64_t* out) {
    *out = fixed_cos_lut(*in, g_fm.sin_lut);
    if (auto* c = get_fm_tls_counters()) ++c->cos_lut_hits;
    return out;
}

// ============================================================================
// Detour 4: O(1) Stateless Counter-PRNG UpdateShipParallel (0x00166f20)
// ============================================================================
struct ShipParCtx {
    uint8_t**      ships;
    int32_t        count;
    uint32_t       seed;
    uint32_t       counter0;
    const uint8_t* fleet_pool;
    uint8_t*       null_fleet;
    uint64_t       combat_ran[FastmathWorkerPool::kMaxWorkers];
    uint64_t       ooc_skipped[FastmathWorkerPool::kMaxWorkers];
};

void ship_par_worker(uint32_t tid, uint32_t nthreads, void* user_ctx) {
    auto* ctx = static_cast<ShipParCtx*>(user_ctx);
    const int32_t total = ctx->count;
    const int32_t begin = static_cast<int32_t>((static_cast<int64_t>(total) * tid) / nthreads);
    const int32_t end   = static_cast<int32_t>((static_cast<int64_t>(total) * (tid + 1u)) / nthreads);

    uint8_t** const ships     = ctx->ships;
    const uint32_t seed       = ctx->seed;
    const uint32_t counter0   = ctx->counter0;
    const uint8_t* fpool      = ctx->fleet_pool;
    uint8_t* const null_fleet = ctx->null_fleet;

    uint64_t ran = 0;
    uint64_t skp = 0;

    for (int32_t i = begin; i < end; ++i) {
        if (i + 8 < end) {
            const uint8_t* pf = ships[i + 8];
            if (pf) {
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0x80), _MM_HINT_T0);
            }
        }
        uint8_t* const ship = ships[i];
        const uint32_t fhandle = *reinterpret_cast<const uint32_t*>(ship + 0xa8);
        const uint8_t* fleet   = resolve_fleet_fast(fpool, null_fleet, fhandle);
        if (!is_fleet_in_combat_v314(fleet)) {
            ++skp;
            continue;
        }

        const uint32_t rng_val = crandom_eval_exact(seed, counter0 + static_cast<uint32_t>(i));
        g_fm.fn_ship_par_body(ship, rng_val);
        ++ran;
    }

    ctx->combat_ran[tid]  = ran;
    ctx->ooc_skipped[tid] = skp;
}

void __fastcall detour_update_ship_parallel(void* game_state, int32_t num_chunks) {
    ++g_fm.shippar_calls;
    const uintptr_t b = g_fm.exe_base;
    const int32_t n = *reinterpret_cast<const int32_t*>(b + fastmath_rva::kStaticShipPtrArr + 0x14);
    if (n <= 0) {
        return;
    }

    // Fallback to vanilla ONLY if random history ring-buffer recording (0x02c17c40) is active.
    const uint8_t rec_hist = *reinterpret_cast<const uint8_t*>(b + fastmath_rva::kRecordRngHistoryGlobal);
    if (rec_hist != 0) {
        ++g_fm.shippar_fallbacks;
        g_fm.orig_update_shippar(game_state, num_chunks);
        return;
    }

    void* const tracker    = g_fm.fn_get_dbg_tracker();
    const uint32_t dbg_flg = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tracker) + 0x38);

    // O(1) Stateless Counter-PRNG Advance (exact match of 0x0166f5a0 for count=n)
    auto* const rng_cnt_ptr = reinterpret_cast<uint32_t*>(b + fastmath_rva::kRngCounterGlobal);
    auto* const rng_shd_ptr = reinterpret_cast<uint32_t*>(b + fastmath_rva::kRngCounterShadowGlobal);
    const uint32_t counter0 = *rng_cnt_ptr;
    const uint32_t seed     = *reinterpret_cast<const uint32_t*>(b + fastmath_rva::kRngSeedGlobal);
    const uint32_t counter1 = counter0 + static_cast<uint32_t>(n);

    // One-time live shadow verification of crandom_eval_exact vs real 0x0166f5a0 when VERIFY=1
    if (g_fm.verify_limit > 0 && g_fm.verify_rng_checked == 0) {
        const uint32_t sample_n = static_cast<uint32_t>(std::min<int32_t>(n, 256));
        uint32_t real_buf[256] = {};
        auto* const log_rng_ptr = reinterpret_cast<uint8_t*>(b + fastmath_rva::kLogRngGlobal);
        auto* const in_par_ptr  = reinterpret_cast<uint8_t*>(b + fastmath_rva::kInParallelFlagGlobal);
        auto* const dbg_flg_ptr = reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38);
        const uint8_t saved_log = *log_rng_ptr;
        const uint8_t saved_par = *in_par_ptr;
        *log_rng_ptr = 0;
        *dbg_flg_ptr = dbg_flg & ~1u;
        *in_par_ptr  = 0;
        g_fm.fn_crandom_gen_batch("v314_verify", 0, real_buf, sample_n);
        *in_par_ptr  = saved_par;
        *dbg_flg_ptr = dbg_flg;
        *log_rng_ptr = saved_log;

        uint64_t mm = 0;
        for (uint32_t k = 0; k < sample_n; ++k) {
            const uint32_t fast_v = crandom_eval_exact(seed, counter0 + k);
            if (fast_v != real_buf[k]) ++mm;
        }
        g_fm.verify_rng_checked    += sample_n;
        g_fm.verify_rng_mismatches += mm;
        if (mm > 0 && g_fm.log_fn) {
            g_fm.log_fn("FASTMATH[v314] VERIFY MISMATCH in CRandom O(1): %llu / %u",
                        static_cast<unsigned long long>(mm), sample_n);
        }
        *rng_cnt_ptr = counter1;
        *rng_shd_ptr = counter1;
    } else {
        *rng_cnt_ptr = counter1;
        *rng_shd_ptr = counter1;
    }

    if ((dbg_flg & 1u) != 0u) {
        const uint32_t last_rng = crandom_eval_exact(seed, counter0 + static_cast<uint32_t>(n - 1));
        g_fm.fn_dbg_tracker_log(
            reinterpret_cast<const char*>(b + fastmath_rva::kS4M4LogFileStr),
            0xd3f,
            reinterpret_cast<const char*>(b + fastmath_rva::kS4M4LogFmtStr),
            n,
            last_rng);
    }
    g_fm.shippar_rng_o1_skipped += static_cast<uint64_t>(n);

    uint8_t** const ships = *reinterpret_cast<uint8_t***>(b + fastmath_rva::kStaticShipPtrArr + 0x08);
    if (!ships) return;

    auto* const in_par_ptr = reinterpret_cast<uint8_t*>(b + fastmath_rva::kInParallelFlagGlobal);
    const uint8_t old_par  = *in_par_ptr;
    *in_par_ptr = 1;

    ShipParCtx ctx{};
    ctx.ships      = ships;
    ctx.count      = n;
    ctx.seed       = seed;
    ctx.counter0   = counter0;
    ctx.fleet_pool = *reinterpret_cast<const uint8_t* const*>(b + fastmath_rva::kFleetPoolPtr);
    ctx.null_fleet = *reinterpret_cast<uint8_t**>(b + fastmath_rva::kNullFleetPtr);

    const bool single_thread = (*reinterpret_cast<const int32_t*>(b + fastmath_rva::kSingleThreadFlagGlobal) == 1);
    const uint32_t nt = (!single_thread && n >= 256) ? g_fm.pool.total_threads() : 1u;

    if (nt > 1u) {
        auto* const dbg_flg_ptr = reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(tracker) + 0x38);
        const uint32_t old_dbg  = *dbg_flg_ptr;
        *dbg_flg_ptr = old_dbg | 2u;

        g_fm.pool.dispatch(&ship_par_worker, &ctx);

        if (((*dbg_flg_ptr & 2u) != 0u) && ((old_dbg & 2u) == 0u)) {
            g_fm.fn_flush_dbg_tracker(tracker);
        }
        *dbg_flg_ptr = old_dbg;
    } else {
        ship_par_worker(0u, 1u, &ctx);
    }

    *in_par_ptr = old_par;

    for (uint32_t t = 0; t < nt; ++t) {
        g_fm.shippar_ships_combat_ran += ctx.combat_ran[t];
        g_fm.shippar_ships_ooc_skip   += ctx.ooc_skipped[t];
    }
}

} // namespace

// ============================================================================
// Public API Implementations
// ============================================================================

size_t get_fastmath_verify_table(const FastmathHookVerifyEntry** out_entries) {
    if (out_entries) *out_entries = kFastmathVerifyTable;
    return sizeof(kFastmathVerifyTable) / sizeof(kFastmathVerifyTable[0]);
}

FastmathStatsSnapshot get_opt_fastmath_stats() {
    FastmathStatsSnapshot s{};
    s.enabled                  = g_fm.enabled;
    s.installed                = g_fm.installed;
    s.hooks_ok                 = g_fm.hooks_ok;
    s.hooks_failed             = g_fm.hooks_failed;
    s.worker_threads           = g_fm.pool.total_threads();
    s.feat_trig                = g_fm.feat_trig;
    s.feat_shippar             = g_fm.feat_shippar;
    s.shippar_calls            = g_fm.shippar_calls;
    s.shippar_rng_o1_skipped   = g_fm.shippar_rng_o1_skipped;
    s.shippar_ships_combat_ran = g_fm.shippar_ships_combat_ran;
    s.shippar_ships_ooc_skip   = g_fm.shippar_ships_ooc_skip;
    s.shippar_fallbacks        = g_fm.shippar_fallbacks;
    s.verify_sin_mismatches    = g_fm.verify_sin_mismatches;
    s.verify_rng_checked       = g_fm.verify_rng_checked;
    s.verify_rng_mismatches    = g_fm.verify_rng_mismatches;

    if (g_fm.tls_slots) {
        const LONG cur_cnt = InterlockedCompareExchange(&g_fm.tls_count, 0, 0);
        const uint32_t n = static_cast<uint32_t>(std::min<LONG>(cur_cnt, static_cast<LONG>(kMaxCounterThreads)));
        for (uint32_t i = 0; i < n; ++i) {
            const auto& c = g_fm.tls_slots[i];
            s.sin_quarter_lut_hits  += c.sin_quarter_lut_hits;
            s.sin_quarter_fallbacks += c.sin_quarter_fallbacks;
            s.sin_lut_hits          += c.sin_lut_hits;
            s.cos_lut_hits          += c.cos_lut_hits;
        }
    }
    return s;
}

OptModuleResult init_opt_fastmath(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "fastmath";

    const bool opt_micro    = mts_env_bool(L"MTS_OPT_MICRO", false);
    const bool opt_s4_micro = mts_env_bool(L"MTS_OPT_S4_MICRO", false);
    if (!opt_micro && !opt_s4_micro) {
        g_fm.enabled   = false;
        g_fm.installed = false;
        res.enabled    = false;
        res.installed  = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_MICRO=0, MTS_OPT_S4_MICRO=0)");
        return res;
    }

    g_fm.exe_base     = ctx.exe_base;
    g_fm.log_fn       = ctx.log_fn;
    g_fm.enabled      = true;
    g_fm.installed    = false;
    g_fm.hooks_ok     = 0;
    g_fm.hooks_failed = 0;

    g_fm.feat_trig    = mts_env_bool(L"MTS_OPT_MICRO_MOVE", true);
    g_fm.feat_shippar = mts_env_bool(L"MTS_OPT_S4_MICRO_SHIPPAR",
                                     mts_env_bool(L"MTS_OPT_MICRO_SHIPPAR", true));

    const int v_s4  = mts_env_int(L"MTS_S4_MICRO_VERIFY", 0);
    const int v_m   = mts_env_int(L"MTS_MICRO_VERIFY", 0);
    const int v_env = (v_s4 > 0) ? v_s4 : v_m;
    g_fm.verify_limit = (v_env > 0) ? static_cast<uint64_t>(v_env) : 0ULL;

    const uintptr_t b = ctx.exe_base;
    if (!b) {
        res.enabled      = true;
        res.hooks_failed = 4u;
        g_fm.hooks_failed = 4u;
        std::snprintf(res.summary, sizeof(res.summary), "failed: exe_base is null");
        return res;
    }

    g_fm.fn_ship_par_body     = reinterpret_cast<ShipMicroParBodyFn>(b + fastmath_rva::kShipMicroParallelBody);
    g_fm.fn_get_dbg_tracker   = reinterpret_cast<GetDebugTrackerFn>(b + fastmath_rva::kGetDebugTracker);
    g_fm.fn_flush_dbg_tracker = reinterpret_cast<FlushDebugTrackerFn>(b + fastmath_rva::kFlushDebugTracker);
    g_fm.fn_dbg_tracker_log   = reinterpret_cast<DbgTrackerLogRngFn>(b + fastmath_rva::kDbgTrackerLog);
    g_fm.fn_crandom_gen_batch = reinterpret_cast<CRandomGenBatchFn>(b + fastmath_rva::kCRandomGenerateBatch);

    // Zero-contention TLS counter slots + fast TEB GS probe
    g_fm.tls_idx      = TlsAlloc();
    g_fm.fast_teb_tls = false;
    if (g_fm.tls_idx != TLS_OUT_OF_INDEXES) {
        g_fm.tls_slots = static_cast<FastmathTlsCounters*>(
            VirtualAlloc(nullptr, sizeof(FastmathTlsCounters) * kMaxCounterThreads, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (g_fm.tls_idx < 64u) {
            constexpr uintptr_t kSentinel = 0x5A5A2468ACE0A5A5ULL;
            void* prev_val = TlsGetValue(g_fm.tls_idx);
            if (TlsSetValue(g_fm.tls_idx, reinterpret_cast<void*>(kSentinel))) {
                const uintptr_t check = __readgsqword(
                    static_cast<unsigned long>(kTebTlsSlotsOffset + g_fm.tls_idx * 8u));
                TlsSetValue(g_fm.tls_idx, prev_val);
                if (check == kSentinel) {
                    g_fm.fast_teb_tls = true;
                }
            }
        }
    }

    const uint32_t phys = (ctx.physical_cores > 0u) ? ctx.physical_cores : 4u;
    const int def_t     = static_cast<int>(std::min<uint32_t>(phys, FastmathWorkerPool::kMaxWorkers));
    const int req_t     = mts_env_int(L"MTS_S4_MICRO_THREADS", mts_env_int(L"MTS_MICRO_THREADS", def_t));
    const uint32_t use_t = static_cast<uint32_t>(std::clamp(req_t, 1, static_cast<int>(FastmathWorkerPool::kMaxWorkers)));
    g_fm.pool.configure(use_t, ctx.is_asymmetric_vcache, ctx.vcache_ccd_mask);

    uint32_t ok   = 0;
    uint32_t fail = 0;
    const HookTxMark tx = mts_hook_tx_begin();

    // 1. Quarter-turn Sin LUT + Sin/Cos detours
    if (g_fm.feat_trig) {
        g_fm.sin_lut = static_cast<int32_t*>(
            VirtualAlloc(nullptr, sizeof(int32_t) * kSinLutSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (g_fm.sin_lut) {
            build_sin_quarter_lut(g_fm.sin_lut);

            const bool qsin_ok = mts_install_detour(
                "Sin_QuarterTurn",
                b + fastmath_rva::kSinQuarterTurn,
                reinterpret_cast<void*>(&detour_sin_quarter),
                reinterpret_cast<void**>(&g_fm.orig_sin_quarter),
                kSigSinQuarterTurn,
                sizeof(kSigSinQuarterTurn));
            if (qsin_ok) ++ok; else ++fail;

            const bool sin_ok = mts_install_detour(
                "Sin",
                b + fastmath_rva::kSin,
                reinterpret_cast<void*>(&detour_sin),
                reinterpret_cast<void**>(&g_fm.orig_sin),
                kSigSin,
                sizeof(kSigSin));
            if (sin_ok) ++ok; else ++fail;

            const bool cos_ok = mts_install_detour(
                "Cos",
                b + fastmath_rva::kCos,
                reinterpret_cast<void*>(&detour_cos),
                reinterpret_cast<void**>(&g_fm.orig_cos),
                kSigCos,
                sizeof(kSigCos));
            if (cos_ok) ++ok; else ++fail;

            // Optional exhaustive 157,081-entry + Sin/Cos live shadow verification against vanilla
            if (g_fm.verify_limit > 0 && qsin_ok && g_fm.orig_sin_quarter) {
                uint64_t mm = 0;
                for (size_t i = 0; i < kSinLutSize; ++i) {
                    const int64_t in_v = static_cast<int64_t>(i);
                    int64_t van_out = 0;
                    g_fm.orig_sin_quarter(&van_out, &in_v);
                    if (van_out != static_cast<int64_t>(g_fm.sin_lut[i])) {
                        ++mm;
                    }
                }
                if (sin_ok && cos_ok && g_fm.orig_sin && g_fm.orig_cos) {
                    const int64_t test_angles[] = {
                        0, 1, -1, 157080, 314159, 314160, -314159, 628318, 628319, -628319, 1234567, -7654321
                    };
                    for (int64_t a : test_angles) {
                        int64_t vs = 0, vc = 0;
                        g_fm.orig_sin(&a, &vs);
                        g_fm.orig_cos(&a, &vc);
                        if (fixed_sin_lut(a, g_fm.sin_lut) != vs) ++mm;
                        if (fixed_cos_lut(a, g_fm.sin_lut) != vc) ++mm;
                    }
                }
                g_fm.verify_sin_mismatches = mm;
                if (g_fm.log_fn) {
                    g_fm.log_fn("FASTMATH[v314] VERIFY Sin/Cos LUT: %llu / %zu mismatches",
                                static_cast<unsigned long long>(mm), kSinLutSize);
                }
            }
            if (!qsin_ok && !sin_ok && !cos_ok) {
                g_fm.feat_trig = false;
            }
        } else {
            fail += 3;
            g_fm.feat_trig = false;
        }
    }

    // 2. Stateless O(1) Counter-PRNG UpdateShipParallel
    if (g_fm.feat_shippar) {
        if (mts_install_detour(
                "UpdateShipParallel",
                b + fastmath_rva::kUpdateShipParallel,
                reinterpret_cast<void*>(&detour_update_ship_parallel),
                reinterpret_cast<void**>(&g_fm.orig_update_shippar),
                kSigUpdateShipParallel,
                sizeof(kSigUpdateShipParallel))) {
            ++ok;
        } else {
            ++fail;
            g_fm.feat_shippar = false;
        }
    }

    if (fail > 0u) {
        mts_hook_tx_rollback(tx);
        g_fm.orig_sin_quarter    = nullptr;
        g_fm.orig_sin            = nullptr;
        g_fm.orig_cos            = nullptr;
        g_fm.orig_update_shippar = nullptr;
        g_fm.feat_trig           = false;
        g_fm.feat_shippar        = false;
        ok                       = 0u;
    }

    g_fm.hooks_ok     = ok;
    g_fm.hooks_failed = fail;
    g_fm.installed    = (ok > 0u && fail == 0u);

    res.enabled      = true;
    res.installed    = g_fm.installed;
    res.hooks_ok     = ok;
    res.hooks_failed = fail;
    std::snprintf(res.summary, sizeof(res.summary),
                  "v314 trig=%d shippar=%d(%uT) hooks=%u/%u verify=%llu",
                  g_fm.feat_trig ? 1 : 0,
                  g_fm.feat_shippar ? 1 : 0,
                  g_fm.pool.total_threads(),
                  ok,
                  ok + fail,
                  static_cast<unsigned long long>(g_fm.verify_limit));
    return res;
}

void shutdown_opt_fastmath(bool process_terminating) {
    if (!g_fm.enabled) return;
    g_fm.pool.shutdown(process_terminating);
    if (!process_terminating) {
        if (g_fm.sin_lut) {
            VirtualFree(g_fm.sin_lut, 0, MEM_RELEASE);
            g_fm.sin_lut = nullptr;
        }
        if (g_fm.tls_slots) {
            VirtualFree(g_fm.tls_slots, 0, MEM_RELEASE);
            g_fm.tls_slots = nullptr;
        }
        if (g_fm.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_fm.tls_idx);
            g_fm.tls_idx = TLS_OUT_OF_INDEXES;
        }
        g_fm.enabled   = false;
        g_fm.installed = false;
    }
}

void append_opt_fastmath_json(char* buf, size_t buf_cap, size_t* pos) {
    const FastmathStatsSnapshot s = get_opt_fastmath_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"worker_threads\": %u, "
        "\"feat_trig\": %s, "
        "\"feat_shippar\": %s, "
        "\"sin_quarter_lut_hits\": %llu, "
        "\"sin_quarter_fallbacks\": %llu, "
        "\"sin_lut_hits\": %llu, "
        "\"cos_lut_hits\": %llu, "
        "\"shippar_calls\": %llu, "
        "\"shippar_rng_o1_skipped\": %llu, "
        "\"shippar_ships_combat_ran\": %llu, "
        "\"shippar_ships_ooc_skip\": %llu, "
        "\"shippar_fallbacks\": %llu, "
        "\"verify_sin_mismatches\": %llu, "
        "\"verify_rng_checked\": %llu, "
        "\"verify_rng_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.worker_threads,
        s.feat_trig ? "true" : "false",
        s.feat_shippar ? "true" : "false",
        static_cast<unsigned long long>(s.sin_quarter_lut_hits),
        static_cast<unsigned long long>(s.sin_quarter_fallbacks),
        static_cast<unsigned long long>(s.sin_lut_hits),
        static_cast<unsigned long long>(s.cos_lut_hits),
        static_cast<unsigned long long>(s.shippar_calls),
        static_cast<unsigned long long>(s.shippar_rng_o1_skipped),
        static_cast<unsigned long long>(s.shippar_ships_combat_ran),
        static_cast<unsigned long long>(s.shippar_ships_ooc_skip),
        static_cast<unsigned long long>(s.shippar_fallbacks),
        static_cast<unsigned long long>(s.verify_sin_mismatches),
        static_cast<unsigned long long>(s.verify_rng_checked),
        static_cast<unsigned long long>(s.verify_rng_mismatches));
}

} // namespace mts::v314
