#include "opt_micro.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <emmintrin.h>
#include <intrin.h>
#include <process.h>
#include <vector>
#include <windows.h>
#include <xmmintrin.h>

namespace mts {

// ============================================================================
// Pure Mathematical & Core Helpers (tested directly in mt/test/test_micro.cpp)
// ============================================================================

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
    return fixed_sin_lut(angle + kFixedPiHalfMax, lut);
}

int64_t isqrt64_exact(int64_t n) {
    if (n <= 1) return n;
    // Hardware sqrtsd provides an accurate 53-bit seed (~12 cycles vs ~735 cycles for 21 idivs).
    const uint64_t un = static_cast<uint64_t>(n);
    uint64_t r = static_cast<uint64_t>(std::sqrt(static_cast<double>(un)));
    // Exact integer floor(sqrt(un)) correction (max 1-2 iterations even near 2^63).
    // Note: max r for un <= INT64_MAX is 3,037,000,499 so (r + 1)^2 <= 9.223372e18 < UINT64_MAX.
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
        // Fast path: 0 clamped to [-max_turn, +max_turn] (exact parity when max_turn >= 0;
        // if max_turn < 0, vanilla does: if (0 < -max_turn) return -max_turn; else if (0 > max_turn) return max_turn).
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

// ============================================================================
// Audited Signatures & Verification Descriptor Table (compatible w/ verify_all.py)
// ============================================================================
namespace {

// 6 Detour prologues (all pdata=True, clean 5B stolen)
constexpr uint8_t kSigSinQuarterTurn[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigMoveTowardsFormationPos[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x18, 0x55, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41
};
constexpr uint8_t kSigFleetMoveShipCopyBack[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x7c, 0x24, 0x18, 0x41, 0x56
};
constexpr uint8_t kSigUpdateShipParallelRange[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigFleetMoveSerialPost[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x48, 0x8d, 0x6c, 0x24, 0x90, 0x48
};
constexpr uint8_t kSigShipAuraPhase1Body[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53
};

// 3 Verified mid-function patch blocks inside CGameState::MicroUpdate (0x002ef750)
// M1 @ 0x002f00cc (15B): mov r15d, esi; mov rdi, rsi; test r12, r12; jle 0x1402f01b7
constexpr uint8_t kPatchExpShipSerial[15] = {
    0x44, 0x8b, 0xfe,
    0x48, 0x8b, 0xfe,
    0x4d, 0x85, 0xe4,
    0x0f, 0x8e, 0xdc, 0x00, 0x00, 0x00
};
// M4 @ 0x002efbd3 (24B): mov rdi, rsi; lea r12, [rip+0x21f8793]; mov r15, [rsp+0x40]; test r15, r15; jle 0x1402efeaa
constexpr uint8_t kPatchExpPhase4[24] = {
    0x48, 0x8b, 0xfe,
    0x4c, 0x8d, 0x25, 0x93, 0x87, 0x1f, 0x02,
    0x4c, 0x8b, 0x7c, 0x24, 0x40,
    0x4d, 0x85, 0xff,
    0x0f, 0x8e, 0xbf, 0x02, 0x00, 0x00
};
// M4 @ 0x002f01ca (17B): mov r15, rsi; mov r12, [rsp+0x40]; test r12, r12; jle 0x1402f06f7
constexpr uint8_t kPatchExpPhase9[17] = {
    0x4c, 0x8b, 0xfe,
    0x4c, 0x8b, 0x64, 0x24, 0x40,
    0x4d, 0x85, 0xe4,
    0x0f, 0x8e, 0x1c, 0x05, 0x00, 0x00
};

constexpr MicroHookVerifyEntry kMicroVerifyTable[] = {
    { "MicroShipSerialPatch",      micro_rva::kMicroShipSerialPatch,     kPatchExpShipSerial,         sizeof(kPatchExpShipSerial),         true  },
    { "Sin_QuarterTurn",           micro_rva::kSinQuarterTurn,           kSigSinQuarterTurn,          sizeof(kSigSinQuarterTurn),          false },
    { "MoveTowardsFormationPos",   micro_rva::kMoveTowardsFormationPos,  kSigMoveTowardsFormationPos, sizeof(kSigMoveTowardsFormationPos), false },
    { "FleetMove_ShipCopyBack",    micro_rva::kFleetMoveShipCopyBack,    kSigFleetMoveShipCopyBack,   sizeof(kSigFleetMoveShipCopyBack),   false },
    { "UpdateShipParallel_Range",  micro_rva::kUpdateShipParallelRange,  kSigUpdateShipParallelRange, sizeof(kSigUpdateShipParallelRange), false },
    { "MicroPhase4Patch",          micro_rva::kMicroPhase4Patch,         kPatchExpPhase4,             sizeof(kPatchExpPhase4),             true  },
    { "MicroPhase9Patch",          micro_rva::kMicroPhase9Patch,         kPatchExpPhase9,             sizeof(kPatchExpPhase9),             true  },
    { "FleetMove_SerialPost",      micro_rva::kFleetMoveSerialPost,      kSigFleetMoveSerialPost,     sizeof(kSigFleetMoveSerialPost),     false },
    { "ShipAura_Phase1_Body",      micro_rva::kShipAuraPhase1Body,       kSigShipAuraPhase1Body,      sizeof(kSigShipAuraPhase1Body),      false },
};

// ============================================================================
// Function Pointer Typedefs for Audited Stellaris Routines
// ============================================================================
using SinQuarterFn        = int64_t* (__fastcall*)(int64_t* out, const int64_t* in);
using MoveFormationFn     = void     (__fastcall*)(uint8_t* ship, uint8_t* pos, int64_t* angle, int64_t* dir, int64_t* speed);
using ShipCopyBackFn      = void     (__fastcall*)(void* ctx, const int32_t* range);
using ShipParRangeFn      = void     (__fastcall*)(void* ctx, const int32_t* range);
using FleetMovePostFn     = void     (__fastcall*)(uint8_t* fleet_move);
using ShipAuraPhase1Fn    = void     (__fastcall*)(uint8_t* fleet, uint8_t* aura_out);

using ShipMicroSerialFn   = void     (__fastcall*)(uint8_t* ship);
using ShipMicroParBodyFn  = void     (__fastcall*)(uint8_t* ship, uint32_t rng, const CombatTargetCacheRaw* cache);
using HangarMicroUpdateFn = void     (__fastcall*)(uint8_t* hangar, const void* hangar_ctx);
using BuildTargetCacheFn  = CombatTargetCacheRaw* (__fastcall*)(CombatTargetCacheRaw* out, uint8_t* fleet);
using FleetMicroCombatFn  = void     (__fastcall*)(uint8_t* fleet, const CombatTargetCacheRaw* cache);
using CombatMapInsertFn   = void*    (__fastcall*)(void* dummy, void* out_iter, uint32_t hash, const uint32_t* key, const CombatTargetCacheRaw* val);
using CombatCacheMoveFn   = void*    (__fastcall*)(void* dst, void* src);
using CombatCacheDtorFn   = void     (__fastcall*)(void* cache);
using StrikeCraftMicroFn  = void     (__fastcall*)(uint8_t* sc_mgr);
using MissileMicroFn      = void     (__fastcall*)(uint8_t* missile_mgr, const CombatTargetCacheRaw* cache);
using GetDebugTrackerFn   = void*    (__fastcall*)();
using GetDebugSlotFn      = uint8_t* (__fastcall*)(void* tracker);
using CoordGetGalObjFn    = uint8_t* (__fastcall*)(const uint8_t* coord);
using CoordUpdateZFn      = void     (__fastcall*)(uint8_t* coord);
using FixedAtan2Fn        = int64_t* (__fastcall*)(int64_t* out, const int64_t* y, const int64_t* x);
using FleetIsInactiveFn   = uint8_t  (__fastcall*)(uint8_t* fleet);
using FleetHasArrivedFn   = uint8_t  (__fastcall*)(uint8_t* fleet_move);
using DefaultMoveTempFn   = void*    (__fastcall*)(void* dst);
using AssignMoveTempFn    = void*    (__fastcall*)(void* dst, const void* src);
using PdxArrU32InsertFn   = void     (__fastcall*)(void* arr, int32_t idx, const uint32_t* val);
using ShipGetOwnerFn      = uint8_t* (__fastcall*)(uint8_t* ship);
using CountryHostileFn    = uint8_t  (__fastcall*)(uint8_t* c1, uint8_t* c2);
using CountryFriendlyFn   = uint8_t  (__fastcall*)(uint8_t* c1, uint8_t* c2, uint8_t flag);
using VtableBoolFn        = uint8_t  (__fastcall*)(void* self);
using VtablePtrFn         = uint8_t* (__fastcall*)(void* self);

// ============================================================================
// Zero-Contention Per-Thread Telemetry Counters
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) MicroTlsCounters {
    uint64_t m2_sin_lut_hits          = 0;
    uint64_t m2_sin_fallbacks         = 0;
    uint64_t m2_move_calls            = 0;
    uint64_t m2_move_stationary_clean = 0;
    uint64_t m2_move_near             = 0;
    uint64_t m2_move_far              = 0;
    uint64_t m2_copyback_calls        = 0;
    uint64_t m3_shippar_ranges        = 0;
    uint64_t m3_ships_skipped_ooc     = 0;
    uint64_t m3_ships_combat_zerocopy = 0;
    uint64_t m5_aura_calls            = 0;
    uint64_t verify_move_checked      = 0;
    uint64_t verify_move_mismatches   = 0;
};
#pragma warning(pop)

constexpr uint32_t kMaxCounterThreads = 256u;

// ============================================================================
// Lightweight Lazy-Init CCD0-Pinned Worker Pool (M1 Parallel ShipMicroSerial)
// ============================================================================
// Only uses Win32 kernel32 SRWLOCK + CONDITION_VARIABLE (zero extra .lib imports).
// Zero threads spawned until first M1 call with N >= 512.
// Parks on SleepConditionVariableSRW when idle (0% CPU when idle).
class MicroWorkerPool {
public:
    static constexpr uint32_t kMaxWorkers = 8u; // total threads = bg_workers + main <= 8

    using WorkFn = void (*)(uint32_t thread_idx, uint32_t thread_count, void* user_ctx);

    void configure(uint32_t desired_total_threads, bool pin_vcache, uint64_t vcache_mask) {
        if (desired_total_threads < 1u) desired_total_threads = 1u;
        if (desired_total_threads > kMaxWorkers) desired_total_threads = kMaxWorkers;
        total_threads_ = desired_total_threads;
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

        cur_fn_       = fn;
        cur_ctx_      = user_ctx;
        pending_      = static_cast<LONG>(bg_count_);
        _ReadWriteBarrier();

        AcquireSRWLockExclusive(&lock_);
        ++epoch_;
        ReleaseSRWLockExclusive(&lock_);
        WakeAllConditionVariable(&cv_work_);

        // Main thread executes chunk 0
        fn(0u, bg_count_ + 1u, user_ctx);

        // Wait for background workers (short spin, then Yield/Sleep)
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
            // Do NOT wait on threads during ExitProcess (OS already terminated them).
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
        MicroWorkerPool* pool;
        uint32_t         idx; // 1 .. bg_count_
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
            uintptr_t h = _beginthreadex(nullptr, 0, &worker_entry, &args_[i], 0, nullptr);
            if (h != 0) {
                handles_[created] = reinterpret_cast<HANDLE>(h);
                if (pin_vcache_ && vcache_mask_ != 0) {
                    SetThreadAffinityMask(handles_[created], static_cast<DWORD_PTR>(vcache_mask_));
                }
                ++created;
            }
        }
        bg_count_ = created;
        started_  = true;
    }

    static unsigned __stdcall worker_entry(void* p) {
        WorkerArg* arg = static_cast<WorkerArg*>(p);
        arg->pool->worker_loop(arg->idx);
        return 0;
    }

    void worker_loop(uint32_t my_idx) {
        uint64_t seen_epoch = 0;
        for (;;) {
            // Brief user-mode spin to catch rapid back-to-back micro-ticks without kernel sleep
            uint32_t spins = 0;
            while (seen_epoch == epoch_ && !stop_ && spins < 512u) {
                _mm_pause();
                ++spins;
            }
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
            if (fn) {
                fn(my_idx, bg_count_ + 1u, ctx);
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
struct MicroState {
    uintptr_t exe_base            = 0;
    MtLogFn   log_fn              = nullptr;
    bool      enabled             = false;
    bool      installed           = false;
    uint32_t  hooks_ok            = 0;
    uint32_t  hooks_failed        = 0;

    bool      feat_shipserial     = false;
    bool      feat_move           = false;
    bool      feat_shippar        = false;
    bool      feat_map            = false;
    bool      feat_aura           = false;
    uint64_t  verify_limit        = 0;

    // Original trampolines (for detours)
    SinQuarterFn     orig_sin_quarter     = nullptr;
    MoveFormationFn  orig_move_formation  = nullptr;
    ShipCopyBackFn   orig_ship_copyback   = nullptr;
    ShipParRangeFn   orig_ship_par_range  = nullptr;
    FleetMovePostFn  orig_fleet_move_post = nullptr;
    ShipAuraPhase1Fn orig_ship_aura_p1    = nullptr;

    // Direct internal Stellaris function pointers
    ShipMicroSerialFn   fn_ship_micro_serial   = nullptr;
    ShipMicroParBodyFn  fn_ship_micro_par_body = nullptr;
    HangarMicroUpdateFn fn_hangar_micro_update = nullptr;
    BuildTargetCacheFn  fn_build_target_cache  = nullptr;
    FleetMicroCombatFn  fn_fleet_micro_combat  = nullptr;
    CombatMapInsertFn   fn_combat_map_insert   = nullptr;
    CombatCacheMoveFn   fn_combat_cache_move   = nullptr;
    CombatCacheDtorFn   fn_combat_cache_dtor   = nullptr;
    StrikeCraftMicroFn  fn_strikecraft_micro   = nullptr;
    MissileMicroFn      fn_missile_micro       = nullptr;
    GetDebugTrackerFn   fn_get_debug_tracker   = nullptr;
    GetDebugSlotFn      fn_get_debug_slot      = nullptr;
    CoordGetGalObjFn    fn_coord_get_gal_obj   = nullptr;
    CoordUpdateZFn      fn_coord_update_z      = nullptr;
    FixedAtan2Fn        fn_fixed_atan2         = nullptr;
    FleetIsInactiveFn   fn_fleet_is_inactive   = nullptr;
    FleetHasArrivedFn   fn_fleet_has_arrived   = nullptr;
    DefaultMoveTempFn   fn_default_move_temp   = nullptr;
    AssignMoveTempFn    fn_assign_move_temp    = nullptr;
    PdxArrU32InsertFn   fn_pdx_arr_u32_insert  = nullptr;
    ShipGetOwnerFn      fn_ship_get_owner      = nullptr;
    CountryHostileFn    fn_country_hostile     = nullptr;
    CountryFriendlyFn   fn_country_friendly    = nullptr;

    // Precomputed static empty SCombatTargetCache (valid vtable pointers, 0 sizes)
    CombatTargetCacheRaw empty_cache = {};

    // Precomputed default 256-byte SMoveTemp template (built once lazily via 0x00f54e40)
    uint8_t       default_move_temp[0x100] = {};
    volatile LONG default_move_temp_ready  = 0;

    // 157,081-entry exact quarter-turn sine LUT (613 KiB, L3-resident)
    int32_t* sin_lut = nullptr;

    // Worker pool for M1
    MicroWorkerPool pool;
    std::vector<uint32_t> m1_serial_buckets[MicroWorkerPool::kMaxWorkers];

    // Zero-contention per-thread counter table
    DWORD             tls_idx      = TLS_OUT_OF_INDEXES;
    bool              fast_teb_tls = false;
    volatile LONG     tls_count    = 0;
    MicroTlsCounters* tls_slots    = nullptr;

    // Main-thread-only counters (M1, M4, M5-post)
    uint64_t m1_calls                 = 0;
    uint64_t m1_ships_parallel        = 0;
    uint64_t m1_ships_serial          = 0;
    uint64_t m1_hangars_parallel      = 0;
    uint64_t m4_phase4_calls          = 0;
    uint64_t m4_phase4_noncombat_skip = 0;
    uint64_t m4_phase4_combat_insert  = 0;
    uint64_t m4_phase9_calls          = 0;
    uint64_t m4_phase9_missiles_run   = 0;
    uint64_t m4_phase9_strikecraft    = 0;
    uint64_t m5_post_calls            = 0;
    uint64_t m5_post_fast_idle        = 0;
    uint64_t m5_post_fast_steady      = 0;
    uint64_t m5_post_fallback         = 0;
    uint64_t verify_sin_mismatches    = 0;
    volatile LONG64 verify_move_budget = 0;
};

MicroState g_micro{};

constexpr size_t kMicroTebTlsSlotsOffset = 0x1480u;

inline MicroTlsCounters* get_tls_counters() {
    if (g_micro.fast_teb_tls) {
        auto* c = reinterpret_cast<MicroTlsCounters*>(
            __readgsqword(static_cast<unsigned long>(kMicroTebTlsSlotsOffset + g_micro.tls_idx * 8u)));
        if (c) return c;
    }
    if (g_micro.tls_idx == TLS_OUT_OF_INDEXES || !g_micro.tls_slots) return nullptr;
    const DWORD gle = GetLastError();
    auto* c = static_cast<MicroTlsCounters*>(TlsGetValue(g_micro.tls_idx));
    if (c) {
        SetLastError(gle);
        return c;
    }
    const LONG slot = InterlockedIncrement(&g_micro.tls_count) - 1;
    if (slot >= 0 && static_cast<uint32_t>(slot) < kMaxCounterThreads) {
        c = &g_micro.tls_slots[slot];
        TlsSetValue(g_micro.tls_idx, c);
        SetLastError(gle);
        return c;
    }
    SetLastError(gle);
    return nullptr;
}

// ============================================================================
// Audited Stellaris Entity Pool Lookup Helpers (exact 3-hop parity)
// ============================================================================
inline uint8_t* resolve_fleet_from_handle(uint32_t handle) {
    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(g_micro.exe_base + micro_rva::kFleetPoolPtr);
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
            const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
            uint8_t* obj = const_cast<uint8_t*>(slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + 0x30) == handle) {
                return obj;
            }
        }
    }
    return *reinterpret_cast<uint8_t**>(g_micro.exe_base + micro_rva::kNullFleetPtr);
}

inline uint8_t* resolve_ship_from_handle(uint32_t handle) {
    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(g_micro.exe_base + micro_rva::kShipPoolPtr);
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
            const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
            uint8_t* obj = const_cast<uint8_t*>(slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + 0x18) == handle) {
                return obj;
            }
        }
    }
    return *reinterpret_cast<uint8_t**>(g_micro.exe_base + micro_rva::kNullShipPtr);
}

inline uint8_t* resolve_country_from_handle(uint32_t handle) {
    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(g_micro.exe_base + micro_rva::kCountryPoolPtr);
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
    return *reinterpret_cast<uint8_t**>(g_micro.exe_base + micro_rva::kNullCountryPtr);
}

inline uint8_t* resolve_gal_obj_from_handle(uint32_t handle) {
    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(g_micro.exe_base + micro_rva::kGalObjPoolPtr);
    if (pool) {
        const uint32_t idx = handle & 0xFFFFFFu;
        if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
            const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
            uint8_t* obj = const_cast<uint8_t*>(slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + 0x08) == handle) {
                return obj;
            }
        }
    }
    return *reinterpret_cast<uint8_t**>(g_micro.exe_base + micro_rva::kNullGalObjPtr);
}

inline void prefetch_ship_slot(const uint8_t* pool, uint32_t handle) {
    if (!pool) return;
    const uint32_t idx = handle & 0xFFFFFFu;
    if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
        const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
        const uint8_t* obj = slots[static_cast<size_t>(idx) * 2u + 1u];
        if (obj) {
            _mm_prefetch(reinterpret_cast<const char*>(obj), _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(obj + 0x9C0), _MM_HINT_T0);
        }
    }
}

inline bool call_fleet_is_valid(uint8_t* fleet) {
    void* sub = fleet + 0x18;
    auto* vtbl = *reinterpret_cast<void***>(sub);
    return reinterpret_cast<VtableBoolFn>(vtbl[4])(sub) != 0; // +0x20
}

inline bool call_ship_is_valid(uint8_t* ship) {
    auto* vtbl = *reinterpret_cast<void***>(ship);
    return reinterpret_cast<VtableBoolFn>(vtbl[4])(ship) != 0; // +0x20
}

inline bool call_ship_is_alive(uint8_t* ship) {
    void* sub = ship + 0x20;
    auto* vtbl = *reinterpret_cast<void***>(sub);
    return reinterpret_cast<VtableBoolFn>(vtbl[14])(sub) != 0; // +0x70
}

inline bool call_gal_obj_is_valid(uint8_t* gal) {
    auto* vtbl = *reinterpret_cast<void***>(gal);
    return reinterpret_cast<VtableBoolFn>(vtbl[1])(gal) != 0; // +0x08
}

inline bool is_fleet_in_combat_ship_check(const uint8_t* fleet) {
    // Exact check from 0x00dbca35..0x00dbca50 & 0x00dbcd55..0x00dbcd70:
    //   [fleet+0x810]->[+0x32c] != 0 && [fleet+0x7b4] != 0
    const uint8_t* combat_fleet = *reinterpret_cast<const uint8_t* const*>(fleet + 0x810);
    if (!combat_fleet) return false;
    if (*reinterpret_cast<const int32_t*>(combat_fleet + 0x32c) == 0) return false;
    return (*reinterpret_cast<const int32_t*>(fleet + 0x7b4) != 0);
}

inline void init_empty_combat_cache(CombatTargetCacheRaw* out) {
    std::memset(out->raw, 0, sizeof(out->raw));
    const uintptr_t vt_u32 = g_micro.exe_base + micro_rva::kVtablePdxArrayU32;
    const uintptr_t vt_t1  = g_micro.exe_base + micro_rva::kVtablePdxArrayTarget1;
    const uintptr_t vt_t2  = g_micro.exe_base + micro_rva::kVtablePdxArrayTarget2;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x00) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x18) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x30) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x48) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x60) = vt_u32;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x78) = vt_t1;
    *reinterpret_cast<uintptr_t*>(out->raw + 0x90) = vt_t2;
}

// ============================================================================
// M1: Parallel + Prefetched ShipMicroSerial Loop (0x002f00cc -> 0x002f01b7)
// ============================================================================
struct M1BatchCtx {
    uint8_t** ships;
    int64_t   count;
    uint64_t  hangars_ran[MicroWorkerPool::kMaxWorkers];
    uint64_t  parallel_done[MicroWorkerPool::kMaxWorkers];
};

// Exact layout of stack struct passed to CHangar::MicroUpdate (0x0072ffd0) at [rsp+0x20] in 0x00dbcd00:
//   +0x00: CShip*   ship
//   +0x08: CFleet*  fleet
//   +0x10: uint8_t  in_combat (0 here!)
struct HangarMicroCtx {
    uint8_t* ship;
    uint8_t* fleet;
    uint8_t  in_combat;
    uint8_t  pad[7];
};

void m1_worker_scan(uint32_t tid, uint32_t nthreads, void* user_ctx) {
    auto* ctx = static_cast<M1BatchCtx*>(user_ctx);
    const int64_t total = ctx->count;
    const int64_t begin = (total * static_cast<int64_t>(tid)) / static_cast<int64_t>(nthreads);
    const int64_t end   = (total * static_cast<int64_t>(tid + 1u)) / static_cast<int64_t>(nthreads);

    auto& serial_vec = g_micro.m1_serial_buckets[tid];
    serial_vec.clear();

    uint8_t** const ships = ctx->ships;
    uint64_t hangars_local = 0;
    uint64_t par_local     = 0;

    for (int64_t i = begin; i < end; ++i) {
        if (i + 4 < end) {
            const uint8_t* pf = ships[i + 4];
            if (pf) {
                _mm_prefetch(reinterpret_cast<const char*>(pf), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0x500), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0xA40), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0xB00), _MM_HINT_T0);
            }
        }

        uint8_t* const ship = ships[i];
        const uint32_t fleet_handle = *reinterpret_cast<const uint32_t*>(ship + 0xa58);
        uint8_t* const fleet = resolve_fleet_from_handle(fleet_handle);

        if (!call_fleet_is_valid(fleet)) continue;
        if (!call_ship_is_alive(ship)) continue;

        const uint32_t flags = *reinterpret_cast<const uint32_t*>(ship + 0x510);
        const bool skip_serial_call = (((flags >> 5) & 1u) != 0u) || (((flags >> 8) & 1u) != 0u);

        if (!skip_serial_call) {
            const int32_t nsec = *reinterpret_cast<const int32_t*>(ship + 0xa7c);
            if (nsec > 0) {
                uint8_t* const* secs = *reinterpret_cast<uint8_t* const* const*>(ship + 0xa70);
                const bool in_combat = is_fleet_in_combat_ship_check(fleet);

                if (in_combat) {
                    bool needs_serial = false;
                    for (int32_t s = 0; s < nsec; ++s) {
                        const uint8_t* sec = secs[s];
                        const int32_t nhangars = *reinterpret_cast<const int32_t*>(sec + 0x7c);
                        if (nhangars > 0) {
                            needs_serial = true;
                            break;
                        }
                        const int32_t nweap = *reinterpret_cast<const int32_t*>(sec + 0x64);
                        if (nweap > 0) {
                            const uint8_t* const* weaps = *reinterpret_cast<const uint8_t* const* const*>(sec + 0x58);
                            for (int32_t w = 0; w < nweap; ++w) {
                                if (*reinterpret_cast<const uint8_t*>(weaps[w] + 0xb9) == 1u) {
                                    needs_serial = true;
                                    break;
                                }
                            }
                            if (needs_serial) break;
                        }
                    }
                    if (needs_serial) {
                        // Defer BOTH ShipMicroSerial and post-flags update to ordered main-thread phase.
                        serial_vec.push_back(static_cast<uint32_t>(i));
                        continue;
                    }
                } else {
                    // Not in combat: weapon loop is skipped by 0x00dbcdd0, and CHangar::MicroUpdate (0x0072ffd0)
                    // skips strike-craft launch (0x0073023c) and ONLY updates per-ship [hangar+0x20/+0x28].
                    HangarMicroCtx hctx{};
                    hctx.ship      = ship;
                    hctx.fleet     = fleet;
                    hctx.in_combat = 0;
                    for (int32_t s = 0; s < nsec; ++s) {
                        const uint8_t* sec = secs[s];
                        const int32_t nhangars = *reinterpret_cast<const int32_t*>(sec + 0x7c);
                        if (nhangars > 0) {
                            uint8_t* const* hangars = *reinterpret_cast<uint8_t* const* const*>(sec + 0x70);
                            for (int32_t h = 0; h < nhangars; ++h) {
                                g_micro.fn_hangar_micro_update(hangars[h], &hctx);
                                ++hangars_local;
                            }
                        }
                    }
                }
            }
        }

        // Disjoint per-ship post-update (identical to 0x002f0166..0x002f0178)
        int32_t timer = *reinterpret_cast<int32_t*>(ship + 0xb1c);
        if (timer > 0) {
            *reinterpret_cast<int32_t*>(ship + 0xb1c) = timer - 1;
        }
        *reinterpret_cast<uint32_t*>(ship + 0x510) &= 0xFFFFFFFBu;
        ++par_local;
    }

    ctx->hangars_ran[tid]   = hangars_local;
    ctx->parallel_done[tid] = par_local;
}

extern "C" void __fastcall micro_ship_serial_fast(uint8_t* /*game_state*/, int64_t r12_count) {
    ++g_micro.m1_calls;
    if (r12_count <= 0) return;

    uint8_t** const ships = *reinterpret_cast<uint8_t***>(g_micro.exe_base + micro_rva::kStaticShipPtrArr + 0x08);
    const int32_t arr_sz  = *reinterpret_cast<const int32_t*>(g_micro.exe_base + micro_rva::kStaticShipPtrArr + 0x14);
    if (!ships || arr_sz < r12_count) {
        // Safety fallback: clamp to arr_sz if unexpected mismatch
        if (!ships || arr_sz <= 0) return;
        r12_count = arr_sz;
    }

    M1BatchCtx ctx{};
    ctx.ships = ships;
    ctx.count = r12_count;

    const uint32_t nthreads = (r12_count >= 512) ? g_micro.pool.total_threads() : 1u;
    if (nthreads > 1u) {
        g_micro.pool.dispatch(&m1_worker_scan, &ctx);
    } else {
        m1_worker_scan(0u, 1u, &ctx);
    }

    // Deterministic ascending-index serial phase (exact vanilla order 0..N-1)
    uint64_t serial_tot  = 0;
    uint64_t par_tot     = 0;
    uint64_t hangars_tot = 0;
    for (uint32_t t = 0; t < nthreads; ++t) {
        par_tot     += ctx.parallel_done[t];
        hangars_tot += ctx.hangars_ran[t];
        const auto& vec = g_micro.m1_serial_buckets[t];
        for (uint32_t idx : vec) {
            uint8_t* ship = ships[idx];
            g_micro.fn_ship_micro_serial(ship);
            int32_t timer = *reinterpret_cast<int32_t*>(ship + 0xb1c);
            if (timer > 0) {
                *reinterpret_cast<int32_t*>(ship + 0xb1c) = timer - 1;
            }
            *reinterpret_cast<uint32_t*>(ship + 0x510) &= 0xFFFFFFFBu;
            ++serial_tot;
        }
    }

    g_micro.m1_ships_parallel   += par_tot;
    g_micro.m1_ships_serial     += serial_tot;
    g_micro.m1_hangars_parallel += hangars_tot;
}

// ============================================================================
// M2: Sin_QuarterTurn LUT + Hardware sqrtsd MoveTowardsFormationPosition + CopyBack
// ============================================================================
int64_t* __fastcall detour_sin_quarter(int64_t* out, const int64_t* in) {
    const int64_t x = *in;
    if (static_cast<uint64_t>(x) <= static_cast<uint64_t>(kFixedPiHalfMax)) {
        *out = static_cast<int64_t>(g_micro.sin_lut[static_cast<size_t>(x)]);
        if (auto* c = get_tls_counters()) ++c->m2_sin_lut_hits;
        return out;
    }
    if (auto* c = get_tls_counters()) ++c->m2_sin_fallbacks;
    return g_micro.orig_sin_quarter(out, in);
}

inline void normalize_angle_to_dir_exact(int64_t angle, int64_t* out_dx, int64_t* out_dy) {
    const int64_t y = fixed_cos_lut(angle, g_micro.sin_lut);
    const int64_t x = -fixed_sin_lut(angle, g_micro.sin_lut);
    if (x == 0 && y == 0) {
        *out_dx = 0;
        *out_dy = 0;
        return;
    }
    const int64_t sq  = x * x + y * y;
    const int64_t len = isqrt64_exact(sq);
    *out_dx = fixed_div_exact(x, len);
    *out_dy = fixed_div_exact(y, len);
}

void move_towards_formation_core(uint8_t* ship, uint8_t* pos, int64_t* angle_ptr,
                                 int64_t* dir_ptr, int64_t* speed_ptr,
                                 bool allow_clear_dirty_flag, MicroTlsCounters* c) {
    const int64_t two_pi       = *reinterpret_cast<const int64_t*>(g_micro.exe_base + micro_rva::kFixedTwoPiGlobal);
    const int64_t turn_divisor = *reinterpret_cast<const int64_t*>(g_micro.exe_base + micro_rva::kTurnRateDivisorGlobal);

    const int64_t cur_x = *reinterpret_cast<const int64_t*>(pos + 0x08);
    const int64_t cur_y = *reinterpret_cast<const int64_t*>(pos + 0x10);
    const int64_t tgt_x = *reinterpret_cast<const int64_t*>(ship + 0xa88);
    const int64_t tgt_y = *reinterpret_cast<const int64_t*>(ship + 0xa90);

    const int64_t dx = tgt_x - cur_x;
    const int64_t dy = tgt_y - cur_y;

    // Exact overflow semantics matching: imul rax,rax; imul rcx,rcx; lea r8,[rax+rcx]; lea rax,[r8-0x5f5e100]; test rax,rax; jg far
    const int64_t dist_sq = static_cast<int64_t>(
        static_cast<uint64_t>(dx) * static_cast<uint64_t>(dx) +
        static_cast<uint64_t>(dy) * static_cast<uint64_t>(dy));
    const int64_t far_cmp = static_cast<int64_t>(static_cast<uint64_t>(dist_sq) - 0x5f5e100ULL);

    if (far_cmp <= 0) {
        if (c) ++c->m2_move_near;

        // Fast exact stationary check (~85-90% of ships in late-game galaxies!)
        if (dx == 0 && dy == 0) {
            const int64_t tgt_ang = *reinterpret_cast<const int64_t*>(ship + 0xaf8);
            const int64_t cur_ang = *angle_ptr;
            const int64_t cur_spd = *speed_ptr;

            const int64_t z_tgt   = *reinterpret_cast<const int64_t*>(ship + 0xa98);
            const uint32_t s_tgt  = *reinterpret_cast<const uint32_t*>(ship + 0xaa0);
            const uint8_t f0_tgt  = *reinterpret_cast<const uint8_t*>(ship + 0xaa4);
            const uint8_t f1_tgt  = *reinterpret_cast<const uint8_t*>(ship + 0xaa5);

            int64_t new_ang = cur_ang;
            const int64_t max_turn = *reinterpret_cast<const int64_t*>(ship + 0x8b8);
            const int64_t step = compute_angle_step_exact(tgt_ang, cur_ang, max_turn, two_pi, turn_divisor);
            if (step == 0) {
                new_ang = tgt_ang;
            } else {
                new_ang = cur_ang + step;
            }
            if (two_pi > 0) {
                while (new_ang > kFixedPiWrap)  new_ang -= two_pi;
                while (new_ang < -kFixedPiWrap) new_ang += two_pi;
            }

            int64_t nx = 0, ny = 0;
            normalize_angle_to_dir_exact(new_ang, &nx, &ny);

            // Check if every single output byte is bit-identical to pre-copied shadow state
            const bool unchanged =
                (cur_spd == 0) &&
                (new_ang == cur_ang) &&
                (nx == dir_ptr[0]) &&
                (ny == dir_ptr[1]) &&
                (*reinterpret_cast<const int64_t*>(pos + 0x18) == z_tgt) &&
                (*reinterpret_cast<const uint32_t*>(pos + 0x20) == s_tgt) &&
                (*reinterpret_cast<const uint8_t*>(pos + 0x24) == f0_tgt) &&
                (*reinterpret_cast<const uint8_t*>(pos + 0x25) == f1_tgt);

            if (unchanged && allow_clear_dirty_flag &&
                pos == (ship + 0x12c8) && angle_ptr == reinterpret_cast<int64_t*>(ship + 0x12f8) &&
                dir_ptr == reinterpret_cast<int64_t*>(ship + 0x1300) &&
                speed_ptr == reinterpret_cast<int64_t*>(ship + 0x12f0)) {
                // Zero dirty writes to ship shadow state, and clear copy-back flag so 0x00f64764 skips 80B write-back!
                *reinterpret_cast<uint8_t*>(ship + 0x1320) = 0;
                if (c) ++c->m2_move_stationary_clean;
                return;
            }

            *speed_ptr = 0;
            *reinterpret_cast<int64_t*>(pos + 0x08)  = tgt_x;
            *reinterpret_cast<int64_t*>(pos + 0x10)  = tgt_y;
            *reinterpret_cast<int64_t*>(pos + 0x18)  = z_tgt;
            *reinterpret_cast<uint32_t*>(pos + 0x20) = s_tgt;
            *reinterpret_cast<uint8_t*>(pos + 0x24)  = f0_tgt;
            *reinterpret_cast<uint8_t*>(pos + 0x25)  = f1_tgt;
            *angle_ptr = new_ang;
            dir_ptr[0] = nx;
            dir_ptr[1] = ny;
            return;
        }

        // General near path (dist_sq <= 0x5f5e100, non-zero dx or dy)
        const int64_t dist = isqrt64_exact(dist_sq);
        if (dist < 0x2710LL) {
            *speed_ptr = 0;
            *reinterpret_cast<int64_t*>(pos + 0x08)  = tgt_x;
            *reinterpret_cast<int64_t*>(pos + 0x10)  = tgt_y;
            *reinterpret_cast<int64_t*>(pos + 0x18)  = *reinterpret_cast<const int64_t*>(ship + 0xa98);
            *reinterpret_cast<uint32_t*>(pos + 0x20) = *reinterpret_cast<const uint32_t*>(ship + 0xaa0);
            *reinterpret_cast<uint8_t*>(pos + 0x24)  = *reinterpret_cast<const uint8_t*>(ship + 0xaa4);
            *reinterpret_cast<uint8_t*>(pos + 0x25)  = *reinterpret_cast<const uint8_t*>(ship + 0xaa5);
        } else {
            int64_t spd = *speed_ptr;
            if (dist < spd) spd = dist;
            *speed_ptr = spd;

            const int64_t vx = fixed_mul_exact(fixed_mul_exact(fixed_div_exact(dx, dist), spd), 10000LL);
            const int64_t vy = fixed_mul_exact(fixed_mul_exact(fixed_div_exact(dy, dist), spd), 10000LL);
            const uint8_t* gal = g_micro.fn_coord_get_gal_obj(pos);
            *reinterpret_cast<uint32_t*>(pos + 0x20) = *reinterpret_cast<const uint32_t*>(gal + 0x08);
            *reinterpret_cast<int64_t*>(pos + 0x08)  = cur_x + vx;
            *reinterpret_cast<int64_t*>(pos + 0x10)  = cur_y + vy;
            if (*reinterpret_cast<const uint8_t*>(pos + 0x25) != 0 &&
                *reinterpret_cast<const int64_t*>(pos + 0x18) == 0) {
                g_micro.fn_coord_update_z(pos);
            }
        }

        const int64_t tgt_ang  = *reinterpret_cast<const int64_t*>(ship + 0xaf8);
        const int64_t max_turn = *reinterpret_cast<const int64_t*>(ship + 0x8b8);
        const int64_t step     = compute_angle_step_exact(tgt_ang, *angle_ptr, max_turn, two_pi, turn_divisor);
        int64_t new_ang = (step == 0) ? tgt_ang : (*angle_ptr + step);
        if (two_pi > 0) {
            while (new_ang > kFixedPiWrap)  new_ang -= two_pi;
            while (new_ang < -kFixedPiWrap) new_ang += two_pi;
        }
        *angle_ptr = new_ang;
        normalize_angle_to_dir_exact(new_ang, &dir_ptr[0], &dir_ptr[1]);
        return;
    }

    // Far path (0x00dc0b1a..0x00dc0ef9)
    if (c) ++c->m2_move_far;

    int64_t atan_out = 0;
    g_micro.fn_fixed_atan2(&atan_out, &dy, &dx);
    const int64_t target_ang = atan_out - 0x265acLL;

    int64_t old_dx = 0, old_dy = 0;
    normalize_angle_to_dir_exact(*reinterpret_cast<const int64_t*>(ship + 0xae8), &old_dx, &old_dy);

    // Exact dot product (0x006c0310)
    int64_t dot = fixed_mul_exact(old_dx, dx) + fixed_mul_exact(old_dy, dy);
    if (dot < 0) dot = 0;

    const int64_t ship_turn_div = *reinterpret_cast<const int64_t*>(ship + 0x1010);
    int64_t turn_mult = fixed_div_exact(dot, ship_turn_div);
    if (turn_mult < kFixedScale) turn_mult = kFixedScale;
    const int64_t max_turn = fixed_mul_exact(*reinterpret_cast<const int64_t*>(ship + 0x8b8), turn_mult);

    const int64_t step = compute_angle_step_exact(target_ang, *angle_ptr, max_turn, two_pi, turn_divisor);
    int64_t new_ang = *angle_ptr + step;

    const int64_t accel   = *reinterpret_cast<const int64_t*>(ship + 0x8b0);
    const int64_t cand    = *speed_ptr + accel;
    const int64_t new_spd = (cand < dot) ? cand : dot;
    *speed_ptr = new_spd;

    if (two_pi > 0) {
        while (new_ang > kFixedPiWrap)  new_ang -= two_pi;
        while (new_ang < -kFixedPiWrap) new_ang += two_pi;
    }
    *angle_ptr = new_ang;

    int64_t nx = 0, ny = 0;
    normalize_angle_to_dir_exact(new_ang, &nx, &ny);
    dir_ptr[0] = nx;
    dir_ptr[1] = ny;

    const int64_t mx = fixed_mul_exact(fixed_mul_exact(nx, new_spd), 10000LL);
    const int64_t my = fixed_mul_exact(fixed_mul_exact(ny, new_spd), 10000LL);
    const uint8_t* gal = resolve_gal_obj_from_handle(*reinterpret_cast<const uint32_t*>(pos + 0x20));
    *reinterpret_cast<uint32_t*>(pos + 0x20) = *reinterpret_cast<const uint32_t*>(gal + 0x08);
    *reinterpret_cast<int64_t*>(pos + 0x08)  = cur_x + mx;
    *reinterpret_cast<int64_t*>(pos + 0x10)  = cur_y + my;
    if (*reinterpret_cast<const uint8_t*>(pos + 0x25) != 0 &&
        *reinterpret_cast<const int64_t*>(pos + 0x18) == 0) {
        g_micro.fn_coord_update_z(pos);
    }
}

void __fastcall detour_move_towards_formation(uint8_t* ship, uint8_t* pos, int64_t* angle_ptr,
                                              int64_t* dir_ptr, int64_t* speed_ptr) {
    auto* c = get_tls_counters();
    if (c) ++c->m2_move_calls;

    // Debug instant-snap flag (0 in normal gameplay): defer to vanilla
    if (*reinterpret_cast<const uint8_t*>(g_micro.exe_base + micro_rva::kInstantSnapFlagGlobal) != 0) {
        g_micro.orig_move_formation(ship, pos, angle_ptr, dir_ptr, speed_ptr);
        return;
    }

    // Optional live shadow verification (MTS_MICRO_VERIFY=N)
    if (g_micro.verify_limit > 0 && InterlockedDecrement64(&g_micro.verify_move_budget) >= 0) {
        uint8_t pos_in[0x28];
        std::memcpy(pos_in, pos, sizeof(pos_in));
        const int64_t ang_in = *angle_ptr;
        const int64_t dir_in[2] = { dir_ptr[0], dir_ptr[1] };
        const int64_t spd_in = *speed_ptr;

        // Run fast path without mutating dirty flag yet
        move_towards_formation_core(ship, pos, angle_ptr, dir_ptr, speed_ptr, false, c);

        uint8_t pos_fast[0x28];
        std::memcpy(pos_fast, pos, sizeof(pos_fast));
        const int64_t ang_fast = *angle_ptr;
        const int64_t dir_fast[2] = { dir_ptr[0], dir_ptr[1] };
        const int64_t spd_fast = *speed_ptr;

        // Restore inputs and run vanilla
        std::memcpy(pos, pos_in, sizeof(pos_in));
        *angle_ptr = ang_in;
        dir_ptr[0] = dir_in[0];
        dir_ptr[1] = dir_in[1];
        *speed_ptr = spd_in;
        g_micro.orig_move_formation(ship, pos, angle_ptr, dir_ptr, speed_ptr);

        const bool match =
            (std::memcmp(pos_fast + 0x08, pos + 0x08, 0x1E) == 0) &&
            (ang_fast == *angle_ptr) &&
            (dir_fast[0] == dir_ptr[0]) &&
            (dir_fast[1] == dir_ptr[1]) &&
            (spd_fast == *speed_ptr);
        if (c) {
            ++c->verify_move_checked;
            if (!match) ++c->verify_move_mismatches;
        }
        if (!match && g_micro.log_fn) {
            g_micro.log_fn("OPT MICRO VERIFY MISMATCH in MoveTowardsFormationPos: "
                           "ang(%lld vs %lld) spd(%lld vs %lld) dir(%lld,%lld vs %lld,%lld)",
                           ang_fast, *angle_ptr, spd_fast, *speed_ptr,
                           dir_fast[0], dir_fast[1], dir_ptr[0], dir_ptr[1]);
        }
        return;
    }

    move_towards_formation_core(ship, pos, angle_ptr, dir_ptr, speed_ptr, true, c);
}

void __fastcall detour_fleet_move_ship_copyback(void* ctx, const int32_t* range) {
    if (auto* c = get_tls_counters()) ++c->m2_copyback_calls;
    const int32_t begin = range[0];
    const int32_t end   = range[1];
    if (begin >= end) return;

    // Hoist TLS debug slot lookup ONCE per chunk (vanilla called 0x01d0b8e0 + 0x01d0aac0 per ship!)
    void* tracker = g_micro.fn_get_debug_tracker();
    uint8_t* dbg_slot = g_micro.fn_get_debug_slot(tracker);

    uint8_t* const arr_ptr = *reinterpret_cast<uint8_t* const*>(ctx);
    uint8_t** const ships  = *reinterpret_cast<uint8_t***>(arr_ptr + 0x08);

    for (int32_t i = begin; i < end; ++i) {
        if (i + 4 < end) {
            const uint8_t* pf = ships[i + 4];
            if (pf) {
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0x20), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0x12D0), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0x1310), _MM_HINT_T0);
            }
        }
        *reinterpret_cast<int32_t*>(dbg_slot + 0x10) = i;
        uint8_t* const s = ships[i];
        if (!call_ship_is_alive(s)) continue;
        if (*reinterpret_cast<const uint8_t*>(s + 0x1320) == 0) continue;

        *reinterpret_cast<int64_t*>(s + 0xab0)  = *reinterpret_cast<const int64_t*>(s + 0x12d0);
        *reinterpret_cast<int64_t*>(s + 0xab8)  = *reinterpret_cast<const int64_t*>(s + 0x12d8);
        *reinterpret_cast<int64_t*>(s + 0xac0)  = *reinterpret_cast<const int64_t*>(s + 0x12e0);
        *reinterpret_cast<uint32_t*>(s + 0xac8) = *reinterpret_cast<const uint32_t*>(s + 0x12e8);
        *reinterpret_cast<uint8_t*>(s + 0xacc)  = *reinterpret_cast<const uint8_t*>(s + 0x12ec);
        *reinterpret_cast<uint8_t*>(s + 0xacd)  = *reinterpret_cast<const uint8_t*>(s + 0x12ed);
        *reinterpret_cast<int64_t*>(s + 0xad0)  = *reinterpret_cast<const int64_t*>(s + 0x12f0);
        *reinterpret_cast<int64_t*>(s + 0xae8)  = *reinterpret_cast<const int64_t*>(s + 0x12f8);
        *reinterpret_cast<int64_t*>(s + 0xad8)  = *reinterpret_cast<const int64_t*>(s + 0x1300);
        *reinterpret_cast<int64_t*>(s + 0xae0)  = *reinterpret_cast<const int64_t*>(s + 0x1308);
        *reinterpret_cast<uint32_t*>(s + 0xaf0) = *reinterpret_cast<const uint32_t*>(s + 0x1310);
        *reinterpret_cast<uint8_t*>(s + 0x1320) = 0;
    }
}

// ============================================================================
// M3: Zero-Copy + In-Combat Pre-Filter UpdateShipParallel_Range (0x002eee00)
// ============================================================================
void __fastcall detour_update_ship_parallel_range(void* ctx, const int32_t* range) {
    const int32_t begin = range[0];
    const int32_t end   = range[1];
    if (begin >= end) return;

    auto* c = get_tls_counters();
    if (c) ++c->m3_shippar_ranges;

    // Hoist TLS debug slot lookup ONCE per chunk (saves 53,680 calls/micro-tick!)
    void* tracker = g_micro.fn_get_debug_tracker();
    uint8_t* dbg_slot = g_micro.fn_get_debug_slot(tracker);

    uint8_t* const ship_arr_hdr = *reinterpret_cast<uint8_t* const*>(static_cast<const uint8_t*>(ctx) + 0x00);
    const uint8_t* rand_arr_hdr = *reinterpret_cast<const uint8_t* const*>(static_cast<const uint8_t*>(ctx) + 0x08);
    const uint8_t* map_hdr      = *reinterpret_cast<const uint8_t* const*>(static_cast<const uint8_t*>(ctx) + 0x10);

    uint8_t** const ships       = *reinterpret_cast<uint8_t***>(ship_arr_hdr + 0x08);
    const uint32_t* rand_vals   = *reinterpret_cast<const uint32_t* const*>(rand_arr_hdr + 0x08);

    uint64_t skipped_ooc = 0;
    uint64_t ran_combat  = 0;

    for (int32_t i = begin; i < end; ++i) {
        if (i + 4 < end) {
            const uint8_t* pf = ships[i + 4];
            if (pf) {
                _mm_prefetch(reinterpret_cast<const char*>(pf + 0xa40), _MM_HINT_T0);
            }
        }
        *reinterpret_cast<int32_t*>(dbg_slot + 0x10) = i;
        uint8_t* const ship = ships[i];
        const uint32_t fleet_handle = *reinterpret_cast<const uint32_t*>(ship + 0xa58);
        const uint8_t* fleet = resolve_fleet_from_handle(fleet_handle);

        // Exact early-out identical to 0x00dbca35..0x00dbca50 BEFORE probing 3.15 MB hash map!
        if (!is_fleet_in_combat_ship_check(fleet)) {
            ++skipped_ooc;
            continue;
        }

        // Zero-copy read-only lookup in g_FleetCombatBuffMap (0 allocs, 0 copies, 0 frees!)
        const uint32_t fleet_id = *reinterpret_cast<const uint32_t*>(fleet + 0x30);
        const uint8_t* val_ptr  = probe_fleet_combat_map(map_hdr, fleet_id);
        const CombatTargetCacheRaw* cache_ptr = val_ptr
            ? reinterpret_cast<const CombatTargetCacheRaw*>(val_ptr)
            : &g_micro.empty_cache;

        g_micro.fn_ship_micro_par_body(ship, rand_vals[i], cache_ptr);
        ++ran_combat;
    }

    if (c) {
        c->m3_ships_skipped_ooc     += skipped_ooc;
        c->m3_ships_combat_zerocopy += ran_combat;
    }
}

// ============================================================================
// M4: Sparse g_FleetCombatBuffMap (Phase 4) & Zero-Copy Phase 9 (Missiles)
// ============================================================================
struct MapInsertResult {
    uint8_t* bucket;
    uint8_t  inserted;
    uint8_t  pad[7];
};

extern "C" void __fastcall micro_phase4_fast(int64_t fleet_count) {
    ++g_micro.m4_phase4_calls;
    if (fleet_count <= 0) return;

    const uint32_t* handles = *reinterpret_cast<const uint32_t* const*>(g_micro.exe_base + micro_rva::kStaticFleetHandleArr + 0x08);
    if (!handles) return;

    uint64_t skipped = 0;
    uint64_t inserted = 0;

    for (int64_t i = 0; i < fleet_count; ++i) {
        if (i + 4 < fleet_count) {
            const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(g_micro.exe_base + micro_rva::kFleetPoolPtr);
            if (pool) {
                const uint32_t idx = handles[i + 4] & 0xFFFFFFu;
                if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
                    const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
                    const uint8_t* pf = slots[static_cast<size_t>(idx) * 2u + 1u];
                    if (pf) {
                        _mm_prefetch(reinterpret_cast<const char*>(pf), _MM_HINT_T0);
                        _mm_prefetch(reinterpret_cast<const char*>(pf + 0x7b0), _MM_HINT_T0);
                        _mm_prefetch(reinterpret_cast<const char*>(pf + 0x800), _MM_HINT_T0);
                    }
                }
            }
        }

        uint8_t* const fleet = resolve_fleet_from_handle(handles[i]);
        if (!call_fleet_is_valid(fleet)) continue;

        // Exact combat predicate matching 0x002efc48..0x002efc71
        const uint8_t* other = *reinterpret_cast<const uint8_t* const*>(fleet + 0x810);
        const bool is_combat =
            (other != nullptr) &&
            (((*reinterpret_cast<const uint32_t*>(other + 0x1268) >> 5) & 1u) == 0u) &&
            (*reinterpret_cast<const int32_t*>(other + 0x32c) != 0) &&
            (*reinterpret_cast<const int32_t*>(fleet + 0x7b4) != 0);

        if (!is_combat) {
            // Non-combat fleet: pass read-only empty cache to 0x00d7eaf0 and SKIP inserting empty entry into map!
            g_micro.fn_fleet_micro_combat(fleet, &g_micro.empty_cache);
            ++skipped;
            continue;
        }

        // Combat fleet (~230 fleets): build target cache, run 0x00d7eaf0, insert empty slot + O(1) move-assign!
        CombatTargetCacheRaw local_cache{};
        g_micro.fn_build_target_cache(&local_cache, fleet);
        g_micro.fn_fleet_micro_combat(fleet, &local_cache);

        const uint32_t key  = *reinterpret_cast<const uint32_t*>(fleet + 0x30);
        const uint32_t hash = fnv1a_u32(key);
        MapInsertResult res{};
        g_micro.fn_combat_map_insert(nullptr, &res, hash, &key, &g_micro.empty_cache);
        if (res.bucket) {
            g_micro.fn_combat_cache_move(res.bucket + 0x10, &local_cache);
        }
        g_micro.fn_combat_cache_dtor(&local_cache);
        ++inserted;
    }

    g_micro.m4_phase4_noncombat_skip += skipped;
    g_micro.m4_phase4_combat_insert  += inserted;
}

extern "C" void __fastcall micro_phase9_fast(int64_t fleet_count) {
    ++g_micro.m4_phase9_calls;
    if (fleet_count <= 0) return;

    const uint32_t* handles = *reinterpret_cast<const uint32_t* const*>(g_micro.exe_base + micro_rva::kStaticFleetHandleArr + 0x08);
    const uint8_t*  map_hdr = reinterpret_cast<const uint8_t*>(g_micro.exe_base + micro_rva::kFleetCombatBuffMap);
    if (!handles) return;

    uint64_t sc_run = 0;
    uint64_t ms_run = 0;

    for (int64_t i = 0; i < fleet_count; ++i) {
        if (i + 4 < fleet_count) {
            const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(g_micro.exe_base + micro_rva::kFleetPoolPtr);
            if (pool) {
                const uint32_t idx = handles[i + 4] & 0xFFFFFFu;
                if (idx < *reinterpret_cast<const uint32_t*>(pool + 0x20)) {
                    const uint8_t* const* slots = *reinterpret_cast<const uint8_t* const* const*>(pool + 0x18);
                    const uint8_t* pf = slots[static_cast<size_t>(idx) * 2u + 1u];
                    if (pf) {
                        _mm_prefetch(reinterpret_cast<const char*>(pf + 0x910), _MM_HINT_T0);
                    }
                }
            }
        }

        uint8_t* const fleet = resolve_fleet_from_handle(handles[i]);

        // Strike craft manager at fleet + 0x930: skip call completely when size (+0x1c) == 0
        if (*reinterpret_cast<const int32_t*>(fleet + 0x930 + 0x1c) > 0) {
            g_micro.fn_strikecraft_micro(fleet + 0x930);
            ++sc_run;
        }

        // Missile manager at fleet + 0x910: skip hash lookup & 7-vector copy completely when size (+0x1c) <= 0!
        if (*reinterpret_cast<const int32_t*>(fleet + 0x910 + 0x1c) > 0) {
            const uint32_t fleet_id = *reinterpret_cast<const uint32_t*>(fleet + 0x30);
            const uint8_t* val_ptr  = probe_fleet_combat_map(map_hdr, fleet_id);
            const CombatTargetCacheRaw* cache_ptr = val_ptr
                ? reinterpret_cast<const CombatTargetCacheRaw*>(val_ptr)
                : &g_micro.empty_cache;
            g_micro.fn_missile_micro(fleet + 0x910, cache_ptr);
            ++ms_run;
        }
    }

    g_micro.m4_phase9_strikecraft  += sc_run;
    g_micro.m4_phase9_missiles_run += ms_run;
}

// ============================================================================
// M5: Fast FleetMove_SerialPost (0x00f58190) & Fast ShipAura_Phase1_Body (0x00eb4910)
// ============================================================================
inline void ensure_default_move_temp_built() {
    if (g_micro.default_move_temp_ready == 2) return;
    if (InterlockedCompareExchange(&g_micro.default_move_temp_ready, 1, 0) == 0) {
        std::memset(g_micro.default_move_temp, 0, sizeof(g_micro.default_move_temp));
        g_micro.fn_default_move_temp(g_micro.default_move_temp);
        InterlockedExchange(&g_micro.default_move_temp_ready, 2);
    } else {
        while (g_micro.default_move_temp_ready != 2) {
            _mm_pause();
        }
    }
}

// Exact check matching every data field assigned by 0x00f58380 from 0x00f54e40's default object.
inline bool is_move_temp_already_default(const uint8_t* p) {
    if (*reinterpret_cast<const int32_t*>(p + 0x00) != -1) return false;
    if (p[0x04] != 0 || p[0x08] != 0) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0x20) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x28) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x30) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0x38) != -1 ||
        p[0x3c] != 0 || p[0x3d] != 0) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0x50) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x58) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x60) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0x68) != -1 ||
        p[0x6c] != 0 || p[0x6d] != 0) return false;
    if (*reinterpret_cast<const int32_t*>(p + 0x78) != 0xa ||
        *reinterpret_cast<const int32_t*>(p + 0x7c) != -1) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0x88) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x90) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0x98) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0xa0) != -1 ||
        p[0xa4] != 0 || p[0xa5] != 0) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0xb0) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0xb8) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0xc0) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0xc8) != -1 ||
        p[0xcc] != 0 || p[0xcd] != 0) return false;
    if (*reinterpret_cast<const int64_t*>(p + 0xd8) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0xe0) != 0 ||
        *reinterpret_cast<const int64_t*>(p + 0xe8) != 0 ||
        *reinterpret_cast<const int32_t*>(p + 0xf0) != -1 ||
        p[0xf4] != 0 || p[0xf5] != 0 || p[0xf8] != 0) return false;
    return true;
}

inline void reset_move_temp_fast(uint8_t* fleet_move) {
    uint8_t* dst = fleet_move + 0x188;
    if (is_move_temp_already_default(dst)) return;
    ensure_default_move_temp_built();
    g_micro.fn_assign_move_temp(dst, g_micro.default_move_temp);
}

void __fastcall detour_fleet_move_serial_post(uint8_t* fleet_move) {
    ++g_micro.m5_post_calls;
    uint8_t* const fleet = *reinterpret_cast<uint8_t**>(fleet_move + 0x08);
    const uint32_t flags = *reinterpret_cast<const uint32_t*>(fleet + 0x1268);

    // Fast path 1: inactive/dead or non-moving fleet (skips memset(256)+ctor+assign when already default!)
    if (g_micro.fn_fleet_is_inactive(fleet) != 0 || ((flags >> 9) & 1u) == 0u) {
        ++g_micro.m5_post_fast_idle;
        reset_move_temp_fast(fleet_move);
        return;
    }

    // Fast path 2: steady-state orbiting/moving fleets (state 2 or 3, where 0x00f56920 is NOT called):
    //   Deduplicates the double 0x00f53750 call AND skips default reset when already default!
    const uint32_t state = *reinterpret_cast<const uint32_t*>(fleet_move + 0x180);
    if ((state & 0xFFFFFFFAu) != 0u) {
        // Check interstellar MIA guard (0x00f581cd..0x00f581fa)
        bool interstellar_bug = false;
        if (((flags >> 5) & 1u) == 0u && state != 4u) {
            uint8_t* gal = g_micro.fn_coord_get_gal_obj(fleet_move + 0x78);
            if (!call_gal_obj_is_valid(gal)) {
                interstellar_bug = true;
            }
        }
        if (!interstellar_bug) {
            const bool arrived  = (g_micro.fn_fleet_has_arrived(fleet_move) != 0);
            const int32_t orb_id = *reinterpret_cast<const int32_t*>(fleet_move + 0x188);
            // Only enter/leave orbit transitions need 0x00f60ab0 / 0x00e3b350
            if ((arrived && orb_id != -1) || (!arrived && orb_id == -1)) {
                ++g_micro.m5_post_fast_steady;
                reset_move_temp_fast(fleet_move);
                return;
            }
        }
    }

    ++g_micro.m5_post_fallback;
    g_micro.orig_fleet_move_post(fleet_move);
}

inline void push_u32_pdx_array(uint8_t* arr_hdr, uint32_t val) {
    const int32_t cap  = *reinterpret_cast<const int32_t*>(arr_hdr + 0x10);
    const int32_t size = *reinterpret_cast<const int32_t*>(arr_hdr + 0x14);
    if (size < cap) {
        uint32_t* data = *reinterpret_cast<uint32_t**>(arr_hdr + 0x08);
        data[size] = val;
        *reinterpret_cast<int32_t*>(arr_hdr + 0x14) = size + 1;
        return;
    }
    g_micro.fn_pdx_arr_u32_insert(arr_hdr, size, &val);
}

void __fastcall detour_ship_aura_phase1(uint8_t* fleet, uint8_t* aura_out) {
    if (auto* c = get_tls_counters()) ++c->m5_aura_calls;

    // Zero aura_count_sum (+0x90)
    *reinterpret_cast<int32_t*>(aura_out + 0x90) = 0;

    // 1. Scan fleet's own ships DIRECTLY (zero _alloca, zero inlined std::rotate!) with prefetch
    const int32_t   n_ships   = *reinterpret_cast<const int32_t*>(fleet + 0x32c);
    const uint32_t* ship_ids  = *reinterpret_cast<const uint32_t* const*>(fleet + 0x320);
    const uint8_t*  ship_pool = *reinterpret_cast<const uint8_t* const*>(g_micro.exe_base + micro_rva::kShipPoolPtr);

    for (int32_t i = 0; i < n_ships; ++i) {
        if (i + 4 < n_ships) {
            prefetch_ship_slot(ship_pool, ship_ids[i + 4]);
        }
        const uint32_t h = ship_ids[i];
        const uint8_t* s = resolve_ship_from_handle(h);
        const int32_t c0 = *reinterpret_cast<const int32_t*>(s + 0x9dc);
        if (c0 != 0) {
            push_u32_pdx_array(aura_out + 0x00, h);
            *reinterpret_cast<int32_t*>(aura_out + 0x90) += c0;
        }
        const int32_t c1 = *reinterpret_cast<const int32_t*>(s + 0x9f4);
        if (c1 != 0) {
            push_u32_pdx_array(aura_out + 0x30, h);
            *reinterpret_cast<int32_t*>(aura_out + 0x90) += c1;
        }
    }

    // 2. Scan system-wide aura-emitting ships ([sys + 0x1280], size [sys + 0x128c])
    void* fleet_coord_sub = fleet + 0x38;
    auto* vtbl_fc = *reinterpret_cast<void***>(fleet_coord_sub);
    const uint8_t* coord = reinterpret_cast<VtablePtrFn>(vtbl_fc[1])(fleet_coord_sub); // +0x08
    uint8_t* const sys   = resolve_gal_obj_from_handle(*reinterpret_cast<const uint32_t*>(coord + 0x20));
    if (!call_gal_obj_is_valid(sys)) return;

    const int32_t n_sys_emitters = *reinterpret_cast<const int32_t*>(sys + 0x128c);
    if (n_sys_emitters <= 0) return;

    const uint32_t* sys_emitters = *reinterpret_cast<const uint32_t* const*>(sys + 0x1280);
    uint8_t* const fleet_owner   = resolve_country_from_handle(*reinterpret_cast<const uint32_t*>(fleet + 0x448));

    for (int32_t i = 0; i < n_sys_emitters; ++i) {
        if (i + 4 < n_sys_emitters) {
            prefetch_ship_slot(ship_pool, sys_emitters[i + 4]);
        }
        const uint32_t h = sys_emitters[i];
        uint8_t* const s = resolve_ship_from_handle(h);
        if (!call_ship_is_valid(s)) continue;

        // Skip if already present in aura_out->arr1 (+0x30)
        const int32_t   arr1_sz = *reinterpret_cast<const int32_t*>(aura_out + 0x44);
        const uint32_t* arr1_d  = *reinterpret_cast<const uint32_t* const*>(aura_out + 0x38);
        bool dup = false;
        for (int32_t j = 0; j < arr1_sz; ++j) {
            if (arr1_d[j] == h) {
                dup = true;
                break;
            }
        }
        if (dup) continue;

        uint8_t* const ship_owner = g_micro.fn_ship_get_owner(s);
        if (g_micro.fn_country_hostile(ship_owner, fleet_owner) != 0) {
            push_u32_pdx_array(aura_out + 0x60, h);
            *reinterpret_cast<int32_t*>(aura_out + 0x90) += *reinterpret_cast<const int32_t*>(s + 0xa0c);
        } else if (ship_owner == fleet_owner || g_micro.fn_country_friendly(ship_owner, fleet_owner, 1) != 0) {
            push_u32_pdx_array(aura_out + 0x30, h);
            *reinterpret_cast<int32_t*>(aura_out + 0x90) += *reinterpret_cast<const int32_t*>(s + 0x9f4);
        }
    }
}

// ============================================================================
// Mid-Function Near-Exec Stub Emitter (exact Win64 16B-aligned stack)
// ============================================================================
bool install_midfn_stub_patch(
    const char*    name,
    uintptr_t      patch_addr,
    uintptr_t      resume_addr,
    const uint8_t* expected_bytes,
    size_t         patch_len,
    const uint8_t* stub_code,
    size_t         stub_len)
{
    if (patch_len < 5u || patch_len > 32u || stub_len > 64u) return false;

    uint8_t* stub_mem = static_cast<uint8_t*>(mts_alloc_near_exec(patch_addr, 64u));
    if (!stub_mem) return false;

    const int64_t jmp_to_stub_rel = reinterpret_cast<int64_t>(stub_mem) - static_cast<int64_t>(patch_addr + 5u);
    if (jmp_to_stub_rel < INT32_MIN || jmp_to_stub_rel > INT32_MAX) return false;

    const uintptr_t back_jmp_ip   = reinterpret_cast<uintptr_t>(stub_mem) + stub_len;
    const int64_t   jmp_back_rel  = static_cast<int64_t>(resume_addr) - static_cast<int64_t>(back_jmp_ip + 5u);
    if (jmp_back_rel < INT32_MIN || jmp_back_rel > INT32_MAX) return false;

    std::memcpy(stub_mem, stub_code, stub_len);
    stub_mem[stub_len] = 0xE9u;
    const int32_t back_rel32 = static_cast<int32_t>(jmp_back_rel);
    std::memcpy(stub_mem + stub_len + 1u, &back_rel32, 4u);
    FlushInstructionCache(GetCurrentProcess(), stub_mem, stub_len + 5u);

    uint8_t patch_bytes[32];
    patch_bytes[0] = 0xE9u;
    const int32_t to_rel32 = static_cast<int32_t>(jmp_to_stub_rel);
    std::memcpy(patch_bytes + 1u, &to_rel32, 4u);
    for (size_t i = 5u; i < patch_len; ++i) {
        patch_bytes[i] = 0x90u; // NOP
    }
    return mts_apply_code_patch(name, patch_addr, expected_bytes, patch_bytes, patch_len);
}

bool install_m1_ship_serial_patch(uintptr_t exe_base) {
    // Entry @ 0x002f00cc: rsp%16==0, r13=CGameState*, r12=ship_count, rsi=0
    // Call micro_ship_serial_fast(r13, r12) then jmp 0x002f01b7
    uint8_t stub[32];
    size_t p = 0;
    stub[p++] = 0x4Cu; stub[p++] = 0x89u; stub[p++] = 0xE9u;             // mov rcx, r13
    stub[p++] = 0x4Cu; stub[p++] = 0x89u; stub[p++] = 0xE2u;             // mov rdx, r12
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xECu; stub[p++] = 0x20u; // sub rsp, 0x20
    stub[p++] = 0x48u; stub[p++] = 0xB8u;                                // mov rax, imm64
    const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(&micro_ship_serial_fast);
    std::memcpy(stub + p, &fn_addr, 8u); p += 8u;
    stub[p++] = 0xFFu; stub[p++] = 0xD0u;                                // call rax
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xC4u; stub[p++] = 0x20u; // add rsp, 0x20

    return install_midfn_stub_patch(
        "MicroShipSerialPatch",
        exe_base + micro_rva::kMicroShipSerialPatch,
        exe_base + micro_rva::kMicroShipSerialResume,
        kPatchExpShipSerial,
        sizeof(kPatchExpShipSerial),
        stub, p);
}

bool install_m4_phase4_patch(uintptr_t exe_base) {
    // Entry @ 0x002efbd3: rsp%16==0, [rsp+0x40]=fleet_count, [rbp+0x2b0]=CGameState*, xmm6=1.0f
    // Call micro_phase4_fast([rsp+0x40]), reload r13=[rbp+0x2b0], jmp 0x002efeaa
    uint8_t stub[40];
    size_t p = 0;
    stub[p++] = 0x48u; stub[p++] = 0x8Bu; stub[p++] = 0x4Cu; stub[p++] = 0x24u; stub[p++] = 0x40u; // mov rcx, [rsp+0x40]
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xECu; stub[p++] = 0x20u;                    // sub rsp, 0x20
    stub[p++] = 0x48u; stub[p++] = 0xB8u;                                                          // mov rax, imm64
    const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(&micro_phase4_fast);
    std::memcpy(stub + p, &fn_addr, 8u); p += 8u;
    stub[p++] = 0xFFu; stub[p++] = 0xD0u;                                                          // call rax
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xC4u; stub[p++] = 0x20u;                    // add rsp, 0x20
    stub[p++] = 0x4Cu; stub[p++] = 0x8Bu; stub[p++] = 0xADu;                                       // mov r13, [rbp+0x2b0]
    stub[p++] = 0xB0u; stub[p++] = 0x02u; stub[p++] = 0x00u; stub[p++] = 0x00u;

    return install_midfn_stub_patch(
        "MicroPhase4Patch",
        exe_base + micro_rva::kMicroPhase4Patch,
        exe_base + micro_rva::kMicroPhase4Resume,
        kPatchExpPhase4,
        sizeof(kPatchExpPhase4),
        stub, p);
}

bool install_m4_phase9_patch(uintptr_t exe_base) {
    // Entry @ 0x002f01ca: rsp%16==0, [rsp+0x40]=fleet_count, [rbp+0x2b0]=CGameState*
    // Call micro_phase9_fast([rsp+0x40]), reload r13=[rbp+0x2b0], jmp 0x002f06f7
    uint8_t stub[40];
    size_t p = 0;
    stub[p++] = 0x48u; stub[p++] = 0x8Bu; stub[p++] = 0x4Cu; stub[p++] = 0x24u; stub[p++] = 0x40u; // mov rcx, [rsp+0x40]
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xECu; stub[p++] = 0x20u;                    // sub rsp, 0x20
    stub[p++] = 0x48u; stub[p++] = 0xB8u;                                                          // mov rax, imm64
    const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(&micro_phase9_fast);
    std::memcpy(stub + p, &fn_addr, 8u); p += 8u;
    stub[p++] = 0xFFu; stub[p++] = 0xD0u;                                                          // call rax
    stub[p++] = 0x48u; stub[p++] = 0x83u; stub[p++] = 0xC4u; stub[p++] = 0x20u;                    // add rsp, 0x20
    stub[p++] = 0x4Cu; stub[p++] = 0x8Bu; stub[p++] = 0xADu;                                       // mov r13, [rbp+0x2b0]
    stub[p++] = 0xB0u; stub[p++] = 0x02u; stub[p++] = 0x00u; stub[p++] = 0x00u;

    return install_midfn_stub_patch(
        "MicroPhase9Patch",
        exe_base + micro_rva::kMicroPhase9Patch,
        exe_base + micro_rva::kMicroPhase9Resume,
        kPatchExpPhase9,
        sizeof(kPatchExpPhase9),
        stub, p);
}

} // namespace

// ============================================================================
// Public API Implementations
// ============================================================================

size_t get_micro_verify_table(const MicroHookVerifyEntry** out_entries) {
    if (out_entries) *out_entries = kMicroVerifyTable;
    return sizeof(kMicroVerifyTable) / sizeof(kMicroVerifyTable[0]);
}

MicroStatsSnapshot get_opt_micro_stats() {
    MicroStatsSnapshot s{};
    s.enabled                  = g_micro.enabled;
    s.installed                = g_micro.installed;
    s.hooks_ok                 = g_micro.hooks_ok;
    s.hooks_failed             = g_micro.hooks_failed;
    s.worker_threads           = g_micro.pool.total_threads();
    s.feat_shipserial          = g_micro.feat_shipserial;
    s.feat_move                = g_micro.feat_move;
    s.feat_shippar             = g_micro.feat_shippar;
    s.feat_map                 = g_micro.feat_map;
    s.feat_aura                = g_micro.feat_aura;
    s.m1_calls                 = g_micro.m1_calls;
    s.m1_ships_parallel        = g_micro.m1_ships_parallel;
    s.m1_ships_serial          = g_micro.m1_ships_serial;
    s.m1_hangars_parallel      = g_micro.m1_hangars_parallel;
    s.m4_phase4_calls          = g_micro.m4_phase4_calls;
    s.m4_phase4_noncombat_skip = g_micro.m4_phase4_noncombat_skip;
    s.m4_phase4_combat_insert  = g_micro.m4_phase4_combat_insert;
    s.m4_phase9_calls          = g_micro.m4_phase9_calls;
    s.m4_phase9_missiles_run   = g_micro.m4_phase9_missiles_run;
    s.m4_phase9_strikecraft    = g_micro.m4_phase9_strikecraft;
    s.m5_post_calls            = g_micro.m5_post_calls;
    s.m5_post_fast_idle        = g_micro.m5_post_fast_idle;
    s.m5_post_fast_steady      = g_micro.m5_post_fast_steady;
    s.m5_post_fallback         = g_micro.m5_post_fallback;
    s.verify_sin_mismatches    = g_micro.verify_sin_mismatches;

    if (g_micro.tls_slots) {
        const LONG cur_cnt = InterlockedCompareExchange(&g_micro.tls_count, 0, 0);
        const uint32_t n = static_cast<uint32_t>(std::min<LONG>(cur_cnt, static_cast<LONG>(kMaxCounterThreads)));
        for (uint32_t i = 0; i < n; ++i) {
            const auto& c = g_micro.tls_slots[i];
            s.m2_sin_lut_hits          += c.m2_sin_lut_hits;
            s.m2_sin_fallbacks         += c.m2_sin_fallbacks;
            s.m2_move_calls            += c.m2_move_calls;
            s.m2_move_stationary_clean += c.m2_move_stationary_clean;
            s.m2_move_near             += c.m2_move_near;
            s.m2_move_far              += c.m2_move_far;
            s.m2_copyback_calls        += c.m2_copyback_calls;
            s.m3_shippar_ranges        += c.m3_shippar_ranges;
            s.m3_ships_skipped_ooc     += c.m3_ships_skipped_ooc;
            s.m3_ships_combat_zerocopy += c.m3_ships_combat_zerocopy;
            s.m5_aura_calls            += c.m5_aura_calls;
            s.verify_move_checked      += c.verify_move_checked;
            s.verify_move_mismatches   += c.verify_move_mismatches;
        }
    }
    return s;
}

OptModuleResult init_opt_micro(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "micro";

    const bool master = mts_env_bool(L"MTS_OPT_MICRO", false);
    if (!master) {
        res.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_MICRO=0)");
        return res;
    }

    g_micro.exe_base = ctx.exe_base;
    g_micro.log_fn   = ctx.log_fn;
    g_micro.enabled  = true;

    // Independent sub-toggles (default ON when MTS_OPT_MICRO=1)
    g_micro.feat_shipserial = mts_env_bool(L"MTS_OPT_MICRO_SHIPSERIAL", true);
    g_micro.feat_move       = mts_env_bool(L"MTS_OPT_MICRO_MOVE",       true);
    g_micro.feat_shippar    = mts_env_bool(L"MTS_OPT_MICRO_SHIPPAR",    true);
    g_micro.feat_map        = mts_env_bool(L"MTS_OPT_MICRO_MAP",        true);
    g_micro.feat_aura       = mts_env_bool(L"MTS_OPT_MICRO_AURA",       true);

    const int verify_env = mts_env_int(L"MTS_MICRO_VERIFY", 0);
    g_micro.verify_limit = (verify_env > 0) ? static_cast<uint64_t>(verify_env) : 0ULL;
    // Cap live move shadow-verify calls (default 10,000 when MTS_MICRO_VERIFY=1, or exact N if N > 1)
    g_micro.verify_move_budget = (verify_env == 1) ? 10000LL : static_cast<LONG64>(g_micro.verify_limit);

    // Resolve direct internal Stellaris helpers
    const uintptr_t b = ctx.exe_base;
    g_micro.fn_ship_micro_serial   = reinterpret_cast<ShipMicroSerialFn>(b + micro_rva::kShipMicroSerial);
    g_micro.fn_ship_micro_par_body = reinterpret_cast<ShipMicroParBodyFn>(b + micro_rva::kShipMicroParallelBody);
    g_micro.fn_hangar_micro_update = reinterpret_cast<HangarMicroUpdateFn>(b + micro_rva::kHangarMicroUpdate);
    g_micro.fn_build_target_cache  = reinterpret_cast<BuildTargetCacheFn>(b + micro_rva::kBuildCombatTargetCache);
    g_micro.fn_fleet_micro_combat  = reinterpret_cast<FleetMicroCombatFn>(b + micro_rva::kFleetMicroCombatOrders);
    g_micro.fn_combat_map_insert   = reinterpret_cast<CombatMapInsertFn>(b + micro_rva::kCombatMapInsert);
    g_micro.fn_combat_cache_move   = reinterpret_cast<CombatCacheMoveFn>(b + micro_rva::kCombatCacheMoveAssign);
    g_micro.fn_combat_cache_dtor   = reinterpret_cast<CombatCacheDtorFn>(b + micro_rva::kCombatCacheDtor);
    g_micro.fn_strikecraft_micro   = reinterpret_cast<StrikeCraftMicroFn>(b + micro_rva::kStrikeCraftMicroUpdate);
    g_micro.fn_missile_micro       = reinterpret_cast<MissileMicroFn>(b + micro_rva::kMissileMicroUpdateSerial);
    g_micro.fn_get_debug_tracker   = reinterpret_cast<GetDebugTrackerFn>(b + micro_rva::kGetDebugTracker);
    g_micro.fn_get_debug_slot      = reinterpret_cast<GetDebugSlotFn>(b + micro_rva::kGetDebugThreadSlot);
    g_micro.fn_coord_get_gal_obj   = reinterpret_cast<CoordGetGalObjFn>(b + micro_rva::kCoordGetGalacticObject);
    g_micro.fn_coord_update_z      = reinterpret_cast<CoordUpdateZFn>(b + micro_rva::kCoordUpdateZ);
    g_micro.fn_fixed_atan2         = reinterpret_cast<FixedAtan2Fn>(b + micro_rva::kFixedAtan2);
    g_micro.fn_fleet_is_inactive   = reinterpret_cast<FleetIsInactiveFn>(b + micro_rva::kFleetIsInactive);
    g_micro.fn_fleet_has_arrived   = reinterpret_cast<FleetHasArrivedFn>(b + micro_rva::kFleetHasArrivedOrbit);
    g_micro.fn_default_move_temp   = reinterpret_cast<DefaultMoveTempFn>(b + micro_rva::kDefaultMoveTempCtor);
    g_micro.fn_assign_move_temp    = reinterpret_cast<AssignMoveTempFn>(b + micro_rva::kAssignMoveTemp);
    g_micro.fn_pdx_arr_u32_insert  = reinterpret_cast<PdxArrU32InsertFn>(b + micro_rva::kPdxArrayU32Insert);
    g_micro.fn_ship_get_owner      = reinterpret_cast<ShipGetOwnerFn>(b + micro_rva::kShipGetOwner);
    g_micro.fn_country_hostile     = reinterpret_cast<CountryHostileFn>(b + micro_rva::kCountryIsHostileTo);
    g_micro.fn_country_friendly    = reinterpret_cast<CountryFriendlyFn>(b + micro_rva::kCountryIsAlliedOrFriendly);

    init_empty_combat_cache(&g_micro.empty_cache);

    // Allocate zero-contention TLS counter table + probe fast TEB GS-segment TLS read
    g_micro.tls_idx = TlsAlloc();
    g_micro.fast_teb_tls = false;
    if (g_micro.tls_idx != TLS_OUT_OF_INDEXES) {
        g_micro.tls_slots = static_cast<MicroTlsCounters*>(
            VirtualAlloc(nullptr, sizeof(MicroTlsCounters) * kMaxCounterThreads, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (g_micro.tls_idx < 64u) {
            constexpr uintptr_t kSentinel = 0x5A5A2468ACE0A5A5ULL;
            void* prev_val = TlsGetValue(g_micro.tls_idx);
            if (TlsSetValue(g_micro.tls_idx, reinterpret_cast<void*>(kSentinel))) {
                const uintptr_t check = __readgsqword(
                    static_cast<unsigned long>(kMicroTebTlsSlotsOffset + g_micro.tls_idx * 8u));
                TlsSetValue(g_micro.tls_idx, prev_val);
                if (check == kSentinel) {
                    g_micro.fast_teb_tls = true;
                }
            }
        }
    }

    // Configure lazy M1 worker pool (<= min(physical_cores, 8), pinned to V-Cache CCD on asymmetric X3D)
    const uint32_t phys = (ctx.physical_cores > 0u) ? ctx.physical_cores : 4u;
    const uint32_t def_t = mts_cap_helper_pool_threads(std::min<uint32_t>(phys, MicroWorkerPool::kMaxWorkers));
    const int req_t = mts_env_int(L"MTS_MICRO_THREADS", static_cast<int>(def_t));
    const uint32_t use_t = static_cast<uint32_t>(std::clamp(req_t, 1, static_cast<int>(MicroWorkerPool::kMaxWorkers)));
    g_micro.pool.configure(use_t, ctx.is_asymmetric_vcache, ctx.vcache_ccd_mask);

    uint32_t ok = 0;
    uint32_t fail = 0;
    const HookTxMark tx = mts_hook_tx_begin();

    // M1: Parallel + Prefetched ShipMicroSerial patch (0x002f00cc)
    if (g_micro.feat_shipserial) {
        if (install_m1_ship_serial_patch(b)) {
            ++ok;
        } else {
            ++fail;
            g_micro.feat_shipserial = false;
        }
    }

    // M2: Sin_QuarterTurn LUT + MoveTowardsFormationPosition + CopyBack
    if (g_micro.feat_move) {
        g_micro.sin_lut = static_cast<int32_t*>(
            VirtualAlloc(nullptr, sizeof(int32_t) * kSinLutSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (g_micro.sin_lut) {
            build_sin_quarter_lut(g_micro.sin_lut);
            bool sin_ok = mts_install_detour(
                "Sin_QuarterTurn",
                b + micro_rva::kSinQuarterTurn,
                reinterpret_cast<void*>(&detour_sin_quarter),
                reinterpret_cast<void**>(&g_micro.orig_sin_quarter),
                kSigSinQuarterTurn,
                sizeof(kSigSinQuarterTurn));
            if (sin_ok) {
                ++ok;
                // Optional exhaustive 157,081-entry live verify against vanilla 0x01d0cbf0
                if (g_micro.verify_limit > 0 && g_micro.orig_sin_quarter) {
                    uint64_t mm = 0;
                    for (size_t i = 0; i < kSinLutSize; ++i) {
                        const int64_t in_v = static_cast<int64_t>(i);
                        int64_t van_out = 0;
                        g_micro.orig_sin_quarter(&van_out, &in_v);
                        if (van_out != static_cast<int64_t>(g_micro.sin_lut[i])) {
                            ++mm;
                        }
                    }
                    g_micro.verify_sin_mismatches = mm;
                    if (g_micro.log_fn) {
                        g_micro.log_fn("OPT MICRO VERIFY Sin_QuarterTurn LUT: %llu / %zu mismatches",
                                       static_cast<unsigned long long>(mm), kSinLutSize);
                    }
                }
            } else {
                ++fail;
            }

            if (mts_install_detour(
                    "MoveTowardsFormationPos",
                    b + micro_rva::kMoveTowardsFormationPos,
                    reinterpret_cast<void*>(&detour_move_towards_formation),
                    reinterpret_cast<void**>(&g_micro.orig_move_formation),
                    kSigMoveTowardsFormationPos,
                    sizeof(kSigMoveTowardsFormationPos))) {
                ++ok;
            } else {
                ++fail;
            }

            if (mts_install_detour(
                    "FleetMove_ShipCopyBack",
                    b + micro_rva::kFleetMoveShipCopyBack,
                    reinterpret_cast<void*>(&detour_fleet_move_ship_copyback),
                    reinterpret_cast<void**>(&g_micro.orig_ship_copyback),
                    kSigFleetMoveShipCopyBack,
                    sizeof(kSigFleetMoveShipCopyBack))) {
                ++ok;
            } else {
                ++fail;
            }
        } else {
            fail += 3;
            g_micro.feat_move = false;
        }
    }

    // M3: Zero-Copy + In-Combat Pre-Filter UpdateShipParallel_Range
    if (g_micro.feat_shippar) {
        if (mts_install_detour(
                "UpdateShipParallel_Range",
                b + micro_rva::kUpdateShipParallelRange,
                reinterpret_cast<void*>(&detour_update_ship_parallel_range),
                reinterpret_cast<void**>(&g_micro.orig_ship_par_range),
                kSigUpdateShipParallelRange,
                sizeof(kSigUpdateShipParallelRange))) {
            ++ok;
        } else {
            ++fail;
            g_micro.feat_shippar = false;
        }
    }

    // M4: Sparse Phase 4 + Zero-Copy Phase 9
    if (g_micro.feat_map) {
        if (install_m4_phase4_patch(b)) {
            ++ok;
        } else {
            ++fail;
        }
        if (install_m4_phase9_patch(b)) {
            ++ok;
        } else {
            ++fail;
        }
    }

    // M5: Fast FleetMove_SerialPost + Fast ShipAura_Phase1_Body
    if (g_micro.feat_aura) {
        if (mts_install_detour(
                "FleetMove_SerialPost",
                b + micro_rva::kFleetMoveSerialPost,
                reinterpret_cast<void*>(&detour_fleet_move_serial_post),
                reinterpret_cast<void**>(&g_micro.orig_fleet_move_post),
                kSigFleetMoveSerialPost,
                sizeof(kSigFleetMoveSerialPost))) {
            ++ok;
        } else {
            ++fail;
        }
        if (mts_install_detour(
                "ShipAura_Phase1_Body",
                b + micro_rva::kShipAuraPhase1Body,
                reinterpret_cast<void*>(&detour_ship_aura_phase1),
                reinterpret_cast<void**>(&g_micro.orig_ship_aura_p1),
                kSigShipAuraPhase1Body,
                sizeof(kSigShipAuraPhase1Body))) {
            ++ok;
        } else {
            ++fail;
        }
    }

    if (fail > 0u) {
        mts_hook_tx_rollback(tx);
        g_micro.orig_sin_quarter    = nullptr;
        g_micro.orig_move_formation = nullptr;
        g_micro.orig_ship_copyback  = nullptr;
        g_micro.orig_ship_par_range = nullptr;
        g_micro.orig_fleet_move_post= nullptr;
        g_micro.orig_ship_aura_p1   = nullptr;
        g_micro.feat_shipserial     = false;
        g_micro.feat_move           = false;
        g_micro.feat_shippar        = false;
        g_micro.feat_map            = false;
        g_micro.feat_aura           = false;
        ok = 0u;
    }

    g_micro.hooks_ok     = ok;
    g_micro.hooks_failed = fail;
    g_micro.installed    = (ok > 0u && fail == 0u);

    res.enabled      = true;
    res.installed    = g_micro.installed;
    res.hooks_ok     = ok;
    res.hooks_failed = fail;
    std::snprintf(res.summary, sizeof(res.summary),
                  "shipserial=%d(%uT) move=%d shippar=%d map=%d aura=%d verify=%llu",
                  g_micro.feat_shipserial ? 1 : 0,
                  g_micro.pool.total_threads(),
                  g_micro.feat_move ? 1 : 0,
                  g_micro.feat_shippar ? 1 : 0,
                  g_micro.feat_map ? 1 : 0,
                  g_micro.feat_aura ? 1 : 0,
                  static_cast<unsigned long long>(g_micro.verify_limit));
    return res;
}

void shutdown_opt_micro(bool process_terminating) {
    if (!g_micro.enabled) return;
    g_micro.pool.shutdown(process_terminating);
    if (!process_terminating) {
        if (g_micro.sin_lut) {
            VirtualFree(g_micro.sin_lut, 0, MEM_RELEASE);
            g_micro.sin_lut = nullptr;
        }
        if (g_micro.tls_slots) {
            VirtualFree(g_micro.tls_slots, 0, MEM_RELEASE);
            g_micro.tls_slots = nullptr;
        }
        if (g_micro.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_micro.tls_idx);
            g_micro.tls_idx = TLS_OUT_OF_INDEXES;
        }
        g_micro.enabled   = false;
        g_micro.installed = false;
    }
}

void append_opt_micro_json(char* buf, size_t buf_cap, size_t* pos) {
    const MicroStatsSnapshot s = get_opt_micro_stats();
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
        "\"features\": {\"shipserial\": %s, \"move\": %s, \"shippar\": %s, \"map\": %s, \"aura\": %s}, "
        "\"m1_calls\": %llu, "
        "\"m1_ships_parallel\": %llu, "
        "\"m1_ships_serial\": %llu, "
        "\"m1_hangars_parallel\": %llu, "
        "\"m2_sin_lut_hits\": %llu, "
        "\"m2_sin_fallbacks\": %llu, "
        "\"m2_move_calls\": %llu, "
        "\"m2_move_stationary_clean\": %llu, "
        "\"m2_move_near\": %llu, "
        "\"m2_move_far\": %llu, "
        "\"m2_copyback_calls\": %llu, "
        "\"m3_shippar_ranges\": %llu, "
        "\"m3_ships_skipped_ooc\": %llu, "
        "\"m3_ships_combat_zerocopy\": %llu, "
        "\"m4_phase4_calls\": %llu, "
        "\"m4_phase4_noncombat_skip\": %llu, "
        "\"m4_phase4_combat_insert\": %llu, "
        "\"m4_phase9_calls\": %llu, "
        "\"m4_phase9_missiles_run\": %llu, "
        "\"m4_phase9_strikecraft\": %llu, "
        "\"m5_post_calls\": %llu, "
        "\"m5_post_fast_idle\": %llu, "
        "\"m5_post_fast_steady\": %llu, "
        "\"m5_post_fallback\": %llu, "
        "\"m5_aura_calls\": %llu, "
        "\"verify_sin_mismatches\": %llu, "
        "\"verify_move_checked\": %llu, "
        "\"verify_move_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.worker_threads,
        s.feat_shipserial ? "true" : "false",
        s.feat_move ? "true" : "false",
        s.feat_shippar ? "true" : "false",
        s.feat_map ? "true" : "false",
        s.feat_aura ? "true" : "false",
        static_cast<unsigned long long>(s.m1_calls),
        static_cast<unsigned long long>(s.m1_ships_parallel),
        static_cast<unsigned long long>(s.m1_ships_serial),
        static_cast<unsigned long long>(s.m1_hangars_parallel),
        static_cast<unsigned long long>(s.m2_sin_lut_hits),
        static_cast<unsigned long long>(s.m2_sin_fallbacks),
        static_cast<unsigned long long>(s.m2_move_calls),
        static_cast<unsigned long long>(s.m2_move_stationary_clean),
        static_cast<unsigned long long>(s.m2_move_near),
        static_cast<unsigned long long>(s.m2_move_far),
        static_cast<unsigned long long>(s.m2_copyback_calls),
        static_cast<unsigned long long>(s.m3_shippar_ranges),
        static_cast<unsigned long long>(s.m3_ships_skipped_ooc),
        static_cast<unsigned long long>(s.m3_ships_combat_zerocopy),
        static_cast<unsigned long long>(s.m4_phase4_calls),
        static_cast<unsigned long long>(s.m4_phase4_noncombat_skip),
        static_cast<unsigned long long>(s.m4_phase4_combat_insert),
        static_cast<unsigned long long>(s.m4_phase9_calls),
        static_cast<unsigned long long>(s.m4_phase9_missiles_run),
        static_cast<unsigned long long>(s.m4_phase9_strikecraft),
        static_cast<unsigned long long>(s.m5_post_calls),
        static_cast<unsigned long long>(s.m5_post_fast_idle),
        static_cast<unsigned long long>(s.m5_post_fast_steady),
        static_cast<unsigned long long>(s.m5_post_fallback),
        static_cast<unsigned long long>(s.m5_aura_calls),
        static_cast<unsigned long long>(s.verify_sin_mismatches),
        static_cast<unsigned long long>(s.verify_move_checked),
        static_cast<unsigned long long>(s.verify_move_mismatches));
}

} // namespace mts
