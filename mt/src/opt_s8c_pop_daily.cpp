#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s8c_pop_daily.h"

#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <limits>
#include <vector>

namespace mts {
namespace s8 {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2 / 9281, 0x6b12a621)
// ============================================================================
// Both sites are verified top-level .pdata BeginAddress entries with clean 5B
// branch-free stolen prologues and ZERO overlap across Stages 3A-8.
constexpr uint8_t kSigPopGroupDailySerial[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigPopGroupDailyPrePass2[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x18, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b
};

constexpr S8cPopDailyVerifyEntry kS8cVerifyTable[] = {
    { "S8C1_PopGroupDailySerial",   pop_daily_rva::kPopGroupDailySerial,   kSigPopGroupDailySerial,   sizeof(kSigPopGroupDailySerial),   false },
    { "S8C2_PopGroupDailyPrePass2", pop_daily_rva::kPopGroupDailyPrePass2, kSigPopGroupDailyPrePass2, sizeof(kSigPopGroupDailyPrePass2), false },
};

// ============================================================================
// Game Function Typedefs (Windows x64 __fastcall)
// ============================================================================
using PopDailyFn            = S8cPopDailyTestEnv::PopDailyFn;
using ClearNonWorkingJobsFn = S8cPopDailyTestEnv::ClearNonWorkingJobsFn;
using SyncJobCounts1f0Fn    = S8cPopDailyTestEnv::SyncJobCounts1f0Fn;
using SyncJobCatCounts2b0Fn = S8cPopDailyTestEnv::SyncJobCatCounts2b0Fn;
using CopyTableFn           = S8cPopDailyTestEnv::CopyTableFn;
using ModNodePropDirtyFn    = S8cPopDailyTestEnv::ModNodePropDirtyFn;
using ModMgrEnqueueDirtyFn  = S8cPopDailyTestEnv::ModMgrEnqueueDirtyFn;
using ModValueLookupFn      = S8cPopDailyTestEnv::ModValueLookupFn;
using TickTimedModsFn       = S8cPopDailyTestEnv::TickTimedModsFn;
using CalcSlaverGuildsFn    = S8cPopDailyTestEnv::CalcSlaverGuildsFn;
using PlanetGetCoordObjFn   = S8cPopDailyTestEnv::PlanetGetCoordObjFn;

using VtIsValidFn           = uint8_t        (__fastcall*)(const void* sub_obj);
using VtGetArrFn            = const uint8_t* (__fastcall*)(const void* sub_obj);
using PlanetGetOwnerSretFn  = uint32_t*      (__fastcall*)(void* planet, uint32_t* out_owner_h);

// ============================================================================
// Hashing & Environment Parsing Helpers
// ============================================================================
inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

uint64_t parse_verify_limit_str(const wchar_t* s) noexcept {
    if (!s || !*s) return 0u;
    while (*s == L' ' || *s == L'\t') ++s;
    if (_wcsicmp(s, L"false") == 0 || _wcsicmp(s, L"no") == 0 ||
        _wcsicmp(s, L"off") == 0   || std::wcscmp(s, L"0") == 0)
    {
        return 0u;
    }
    if (_wcsicmp(s, L"true") == 0 || _wcsicmp(s, L"yes") == 0 ||
        _wcsicmp(s, L"on") == 0   || std::wcscmp(s, L"1") == 0)
    {
        return (std::numeric_limits<uint64_t>::max)();
    }
    wchar_t* endp = nullptr;
    const unsigned long long v = std::wcstoull(s, &endp, 10);
    return static_cast<uint64_t>(v);
}

// ============================================================================
// Fast TEB TLS (`gs:[0x1480 + tls_idx * 8]`) Telemetry & Per-Thread Cache
//   ZERO shared global atomic LOCK XADD on hot paths!
// ============================================================================
enum class SlaverCountryState : uint8_t {
    kUnknown       = 0,
    kNoSlaverMult  = 1, // owner invalid OR country->m_Modifier[0xae] <= 0 -> 0x007486f0 is guaranteed 0
    kHasSlaverMult = 2, // country->m_Modifier[0xae] > 0 -> run exact [colony+0x10e8] scan + 0x007486f0
};

struct ColonySlaverCacheSlot {
    uint32_t           date_ticks  = 0xFFFFFFFFu;
    uint32_t           colony_h    = 0xFFFFFFFFu;
    const uint8_t*     colony_ptr  = nullptr;
    uint64_t           coord_val   = 0;
    SlaverCountryState state       = SlaverCountryState::kUnknown;
    uint8_t            pad_[7]     = {};
};

struct CountrySlaverCacheSlot {
    uint32_t           date_ticks  = 0xFFFFFFFFu;
    int32_t            mod_ids_cnt = -1;
    const uint8_t*     country_ptr = nullptr;
    const int32_t*     mod_ids_ptr = nullptr;
    SlaverCountryState state       = SlaverCountryState::kUnknown;
    uint8_t            pad_[7]     = {};
};

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S8cThreadSlot {
    // S8C1 counters
    uint64_t serial_calls                    = 0;
    uint64_t serial_invalid_colony_skips     = 0;
    uint64_t serial_nonworking_empty_skips   = 0;
    uint64_t serial_nonworking_clears        = 0;
    uint64_t serial_steady_fast_skips        = 0;
    uint64_t serial_bit7_fast_commits        = 0;
    uint64_t serial_partial_table_resyncs    = 0;
    uint64_t serial_owner_country_elided     = 0;
    uint64_t serial_vt250_elided             = 0;
    uint64_t serial_rare_dirty_fallbacks     = 0;

    // S8C2 counters
    uint64_t prepass2_calls                  = 0;
    uint64_t prepass2_rank_slaver_skips      = 0;
    uint64_t prepass2_cached_noslaver_skips  = 0;
    uint64_t prepass2_active_slaver_evals    = 0;
    uint64_t prepass2_empty_hash_skips       = 0;
    uint64_t prepass2_empty_timed_mod_skips  = 0;
    uint64_t prepass2_rfo_writes_avoided     = 0;

    // Per-thread L1-resident tick-stamped PrePass2 caches (zero locks)
    static constexpr size_t kColonyCacheCap  = 32u; // power-of-2
    static constexpr size_t kCountryCacheCap = 16u; // power-of-2
    uint32_t                reset_epoch      = 0;
    ColonySlaverCacheSlot   colony_cache[kColonyCacheCap]{};
    CountrySlaverCacheSlot  country_cache[kCountryCacheCap]{};
};
#pragma warning(pop)

constexpr size_t kTebTlsSlotsOff = 0x1480u;
constexpr size_t kMaxS8cThreads  = 256u;

S8cThreadSlot         g_tls_slots[kMaxS8cThreads]{};
std::atomic<uint32_t> g_tls_slot_count{0};
std::atomic<uint32_t> g_cache_reset_epoch{1};

// ============================================================================
// Module Runtime State
// ============================================================================
struct S8cRuntimeState {
    bool      enabled                  = false;
    bool      installed                = false;
    bool      enable_serial            = true;
    bool      enable_prepass2          = true;
    bool      test_mode                = false;
    bool      fast_teb_tls             = false;
    DWORD     tls_idx                  = TLS_OUT_OF_INDEXES;
    uintptr_t exe_base                 = 0;
    MtLogFn   log_fn                   = nullptr;
    uint32_t  hooks_ok                 = 0;
    uint32_t  hooks_failed             = 0;

    uint64_t              verify_limit = 0;
    std::atomic<uint64_t> verify_checks{0};
    std::atomic<uint64_t> verify_mismatches{0};
    std::atomic<uint32_t> verify_logs{0};

    // Known vtable method VAs for guarded devirtualization
    uintptr_t va_vt_ret_true           = 0;
    uintptr_t va_vt_ret_false          = 0;
    uintptr_t va_vt_scratch250_get_arr = 0;
    uintptr_t va_vt_jobtype_is_valid   = 0;
    uintptr_t va_vt_proptable_get_keys = 0;
    uintptr_t va_vt_table1f0_key_valid = 0;
    uintptr_t va_vt_table2b0_key_valid = 0;

    // Detour trampolines
    PopDailyFn            orig_daily_serial        = nullptr;
    PopDailyFn            orig_daily_prepass2      = nullptr;

    // Internal Stellaris engine helpers
    ClearNonWorkingJobsFn fn_clear_nonworking_jobs = nullptr;
    SyncJobCounts1f0Fn    fn_sync_job_counts_1f0   = nullptr;
    SyncJobCatCounts2b0Fn fn_sync_job_cat_2b0      = nullptr;
    CopyTableFn           fn_copy_job_cat_table    = nullptr;
    CopyTableFn           fn_copy_hash_390         = nullptr;
    ModNodePropDirtyFn    fn_modnode_prop_dirty    = nullptr;
    ModMgrEnqueueDirtyFn  fn_modmgr_enqueue_dirty  = nullptr;
    ModValueLookupFn      fn_mod_value_lookup      = nullptr;
    TickTimedModsFn       fn_tick_timed_mods       = nullptr;
    CalcSlaverGuildsFn    fn_calc_slaver_guilds    = nullptr;
    PlanetGetCoordObjFn   fn_planet_get_coord      = nullptr;

    S8cPopDailyTestEnv    test_env{};
};

S8cRuntimeState g_s8c{};

inline void s8c_logf(const char* fmt, ...) {
    if (!g_s8c.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_s8c.log_fn("%s", buf);
}

inline bool probe_s8c_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) return false;
    constexpr uintptr_t kSentinel = 0x58C0DE4213579BDFULL;
    const DWORD gle = GetLastError();
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        SetLastError(gle);
        return false;
    }
    const uintptr_t chk = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOff + idx * 8u));
    TlsSetValue(idx, prev);
    SetLastError(gle);
    return chk == kSentinel;
}

inline void ensure_s8c_tls_allocated() noexcept {
    if (g_s8c.tls_idx == TLS_OUT_OF_INDEXES) {
        g_s8c.tls_idx      = TlsAlloc();
        g_s8c.fast_teb_tls = probe_s8c_fast_teb_tls(g_s8c.tls_idx);
    }
}

inline S8cThreadSlot* get_tls_slot() noexcept {
    S8cThreadSlot* slot = nullptr;
    if (g_s8c.fast_teb_tls) {
        slot = reinterpret_cast<S8cThreadSlot*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOff + g_s8c.tls_idx * 8u)));
    } else if (g_s8c.tls_idx != TLS_OUT_OF_INDEXES) {
        const DWORD gle = GetLastError();
        slot = static_cast<S8cThreadSlot*>(TlsGetValue(g_s8c.tls_idx));
        SetLastError(gle);
    }

    if (!slot) {
        if (g_s8c.tls_idx != TLS_OUT_OF_INDEXES) {
            const DWORD gle = GetLastError();
            const uint32_t idx = g_tls_slot_count.fetch_add(1u, std::memory_order_relaxed);
            slot = &g_tls_slots[idx < kMaxS8cThreads ? idx : (kMaxS8cThreads - 1u)];
            TlsSetValue(g_s8c.tls_idx, slot);
            SetLastError(gle);
        } else {
            static thread_local S8cThreadSlot* t_fallback = nullptr;
            if (!t_fallback) {
                const uint32_t idx = g_tls_slot_count.fetch_add(1u, std::memory_order_relaxed);
                t_fallback = &g_tls_slots[idx < kMaxS8cThreads ? idx : (kMaxS8cThreads - 1u)];
            }
            slot = t_fallback;
        }
    }

    const uint32_t cur_re = g_cache_reset_epoch.load(std::memory_order_relaxed);
    if (slot->reset_epoch != cur_re) {
        for (auto& cs : slot->colony_cache) {
            cs.colony_ptr = nullptr;
            cs.state      = SlaverCountryState::kUnknown;
        }
        for (auto& ks : slot->country_cache) {
            ks.country_ptr = nullptr;
            ks.state       = SlaverCountryState::kUnknown;
        }
        slot->reset_epoch = cur_re;
    }
    return slot;
}

// ============================================================================
// Unified Live / Hermetic Global Accessors
// ============================================================================
inline const uint8_t* get_game_state() noexcept {
    if (g_s8c.test_mode) return static_cast<const uint8_t*>(g_s8c.test_env.game_state_ptr);
    if (!g_s8c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s8c.exe_base + pop_daily_rva::kGameStatePtr);
}

inline const uint8_t* get_colony_pool() noexcept {
    if (g_s8c.test_mode) return static_cast<const uint8_t*>(g_s8c.test_env.colony_pool_ptr);
    if (!g_s8c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s8c.exe_base + pop_daily_rva::kColonyPoolPtr);
}

inline uint8_t* get_null_colony() noexcept {
    if (g_s8c.test_mode) return static_cast<uint8_t*>(g_s8c.test_env.null_colony_ptr);
    if (!g_s8c.exe_base) return nullptr;
    return *reinterpret_cast<uint8_t* const*>(g_s8c.exe_base + pop_daily_rva::kNullColonyPtr);
}

inline const uint8_t* get_pop_job_pool() noexcept {
    if (g_s8c.test_mode) return static_cast<const uint8_t*>(g_s8c.test_env.pop_job_pool_ptr);
    if (!g_s8c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s8c.exe_base + pop_daily_rva::kPopJobPoolPtr);
}

inline uint8_t* get_null_pop_job() noexcept {
    if (g_s8c.test_mode) return static_cast<uint8_t*>(g_s8c.test_env.null_pop_job_ptr);
    if (!g_s8c.exe_base) return nullptr;
    return *reinterpret_cast<uint8_t* const*>(g_s8c.exe_base + pop_daily_rva::kNullPopJobPtr);
}

inline const uint8_t* get_country_pool() noexcept {
    if (g_s8c.test_mode) return static_cast<const uint8_t*>(g_s8c.test_env.country_pool_ptr);
    if (!g_s8c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s8c.exe_base + pop_daily_rva::kCountryPoolPtr);
}

inline uint8_t* get_null_country() noexcept {
    if (g_s8c.test_mode) return static_cast<uint8_t*>(g_s8c.test_env.null_country_ptr);
    if (!g_s8c.exe_base) return nullptr;
    return *reinterpret_cast<uint8_t* const*>(g_s8c.exe_base + pop_daily_rva::kNullCountryPtr);
}

inline const uint8_t* get_null_job_type() noexcept {
    if (g_s8c.test_mode) return static_cast<const uint8_t*>(g_s8c.test_env.null_job_type_ptr);
    if (!g_s8c.exe_base) return nullptr;
    return *reinterpret_cast<const uint8_t* const*>(g_s8c.exe_base + pop_daily_rva::kNullJobTypePtr);
}

inline void* get_mod_node_mgr() noexcept {
    if (g_s8c.test_mode) return g_s8c.test_env.mod_node_mgr_ptr;
    if (!g_s8c.exe_base) return nullptr;
    return *reinterpret_cast<void* const*>(g_s8c.exe_base + pop_daily_rva::kModNodeManagerPtr);
}

inline int32_t get_slave_eligible_max_rank() noexcept {
    if (g_s8c.test_mode) return g_s8c.test_env.slave_eligible_max_rank;
    if (!g_s8c.exe_base) return 0;
    return *reinterpret_cast<const int32_t*>(g_s8c.exe_base + pop_daily_rva::kSlaveEligibleMaxRankI32);
}

inline bool is_in_parallel_block() noexcept {
    if (g_s8c.test_mode) {
        return g_s8c.test_env.parallel_guard_flag_ptr && (*g_s8c.test_env.parallel_guard_flag_ptr != 0u);
    }
    if (!g_s8c.exe_base) return false;
    return *reinterpret_cast<const uint8_t*>(g_s8c.exe_base + pop_daily_rva::kParallelForGuardFlag) != 0u;
}

inline uint32_t read_global_rng_count() noexcept {
    if (g_s8c.test_mode) {
        return g_s8c.test_env.global_rng_cnt_ptr ? *g_s8c.test_env.global_rng_cnt_ptr : 0u;
    }
    if (!g_s8c.exe_base) return 0u;
    return *reinterpret_cast<const uint32_t*>(g_s8c.exe_base + pop_daily_rva::kGlobalRngCount);
}

inline bool should_verify_now() noexcept {
    if (g_s8c.verify_limit == 0u) return false;
    return g_s8c.verify_checks.load(std::memory_order_relaxed) < g_s8c.verify_limit;
}

// ============================================================================
// Exact CEntityPool Lookup & Guarded Devirtualization Helpers
// ============================================================================
template <size_t HandleOff>
inline uint8_t* resolve_pool_entity_exact(
    const uint8_t* pool,
    uint8_t*       null_ent,
    uint32_t       handle) noexcept
{
    if (pool != nullptr) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + pop_daily_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + pop_daily_rva::kPoolSlotsOff);
            if (slots != nullptr) {
                uint8_t* obj = *reinterpret_cast<uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj != nullptr && *reinterpret_cast<const uint32_t*>(obj + HandleOff) == handle) {
                    return obj;
                }
            }
        }
    }
    return null_ent;
}

// Guarded devirtualization of `sub->vt[1](sub)` (`IsValid()`):
//   - 0x001c9600 (`mov al, 1; ret`): CColony+8, CPopGroup+8, CPopJob, CCountry+0x18
//   - 0x0016e4b0 (`xor al, al; ret`): CNullColony+8, CNullPopJob, CNullJobType, CNullCountry+0x18
//   - 0x001cbad0 (`cmp byte [rcx+0x71], 0; sete al; ret`): CJobType
//   - Unknown / overridden vtable: executes indirect `vt[1](sub)` safely.
inline bool call_vt_is_valid(const uint8_t* sub) noexcept {
    if (!sub) return false;
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(sub);
    if (!vt) return false;
    const uintptr_t fn_va = vt[1];
    if (!fn_va) return false;
    if (fn_va == g_s8c.va_vt_ret_true) return true;
    if (fn_va == g_s8c.va_vt_ret_false) return false;
    if (fn_va == g_s8c.va_vt_jobtype_is_valid) {
        return sub[pop_daily_rva::kJobTypeInvalidFlagOff] == 0u;
    }
    return reinterpret_cast<VtIsValidFn>(fn_va)(sub) != 0u;
}

// Guarded devirtualization of 0x0073cc0f..0x0073cc2e:
//   `arr = (scratch + 0x250)->vt[7](); return arr->size > 0 && [scratch + 0x270] > 0;`
//   When vt[7] is standard 0x001cad30 (`lea rax, [rcx - 0x18]; ret`), checks
//   `[scratch + 0x270] > 0` first and reads `[scratch + 0x24c]` with zero virtual calls.
inline bool eval_scratch_250_shifted_positive(const uint8_t* scratch, S8cThreadSlot* ts) noexcept {
    const int32_t  shifted_pops = *reinterpret_cast<const int32_t*>(scratch + pop_daily_rva::kScratchShiftedPopCountOff);
    const uint8_t* sub250       = scratch + pop_daily_rva::kScratchShiftedSubObj250Off;
    const auto*    vt250        = *reinterpret_cast<const uintptr_t* const*>(sub250);
    if (!vt250 || !vt250[7]) return false;

    if (vt250[7] == g_s8c.va_vt_scratch250_get_arr) {
        ++ts->serial_vt250_elided;
        if (shifted_pops <= 0) return false;
        return *reinterpret_cast<const int32_t*>(scratch + pop_daily_rva::kScratchShiftedArrSizeOff) > 0;
    }

    const uint8_t* arr = reinterpret_cast<VtGetArrFn>(vt250[7])(sub250);
    if (!arr || *reinterpret_cast<const int32_t*>(arr + 0x14u) <= 0) return false;
    return shifted_pops > 0;
}

inline bool is_proptable_get_keys_standard(const uint8_t* tbl) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(tbl);
    if (!vt) return false;
    return vt[7] == g_s8c.va_vt_proptable_get_keys &&
           vt[8] == g_s8c.va_vt_proptable_get_keys;
}

// ============================================================================
// S8C1 Steady-State Validators for 0x00747870 (pg+0x2b0) & 0x007477d0 (pg+0x1f0)
// ============================================================================
// Returns true iff `0x00747870(pg, pg + 0x2b0)` is mathematically guaranteed to
// execute zero writes (every entry has `amount > 0` and a valid 16B SJobKey16,
// and `sum(amounts) == pg->m_nPopAmount`).
inline bool is_table_2b0_steady_fast(
    const uint8_t* pg,
    int32_t        pop_amt,
    const uint8_t* job_pool,
    uint8_t*       null_job,
    const uint8_t* null_job_type,
    uint32_t*      out_last_valid_job_h) noexcept
{
    const uint8_t* tbl2b0 = pg + pop_daily_rva::kPgJobCatTable2b0Off;
    const auto*    vt2b0  = *reinterpret_cast<const uintptr_t* const*>(tbl2b0);
    if (!vt2b0) return false;
    if (vt2b0[3] != g_s8c.va_vt_table2b0_key_valid ||
        vt2b0[7] != g_s8c.va_vt_proptable_get_keys ||
        vt2b0[8] != g_s8c.va_vt_proptable_get_keys)
    {
        return false;
    }

    const int32_t amt_cnt = *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0AmtsSizeOff);
    const int32_t key_cnt = *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0KeysSizeOff);
    if (key_cnt < 0 || amt_cnt != key_cnt) return false;

    if (key_cnt == 0) {
        return pop_amt == 0;
    }

    const int32_t* amts = *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob2b0AmtsDataOff);
    const uint8_t* keys = *reinterpret_cast<const uint8_t* const*>(pg + pop_daily_rva::kPgJob2b0KeysDataOff);
    if (!amts || !keys) return false;

    uint32_t sum_u32    = 0u;
    uint32_t last_job_h = 0xFFFFFFFFu;

    for (int32_t i = 0; i < key_cnt; ++i) {
        const int32_t a = amts[i];
        if (a <= 0) return false;

        const uint8_t* kp       = keys + static_cast<size_t>(i) * 16u;
        const uint32_t job_h    = *reinterpret_cast<const uint32_t*>(kp);
        const uint8_t* job_type = *reinterpret_cast<const uint8_t* const*>(kp + 8u);

        // Exact mirror of 0x007375e0 -> 0x007540e0:
        bool key_ok = false;
        if (job_h != 0xFFFFFFFFu && job_h == last_job_h) {
            key_ok = true;
        } else {
            uint8_t* job = resolve_pool_entity_exact<pop_daily_rva::kPopJobHandleOff>(
                job_pool, null_job, job_h);
            if (call_vt_is_valid(job)) {
                key_ok = true;
                if (job_h != 0xFFFFFFFFu) {
                    last_job_h = job_h;
                }
            }
        }

        if (!key_ok) {
            if (job_type != nullptr && call_vt_is_valid(job_type)) {
                key_ok = true;
            } else if (job_type == null_job_type && job_h == 0xFFFFFFFFu) {
                key_ok = true;
            }
        }

        if (!key_ok) return false;
        sum_u32 += static_cast<uint32_t>(a);
    }

    if (out_last_valid_job_h) {
        *out_last_valid_job_h = last_job_h;
    }
    return static_cast<int32_t>(sum_u32) == pop_amt;
}

// Returns true iff `0x007477d0(pg)` is mathematically guaranteed to execute zero
// writes (every entry in `pg + 0x1f0` has `amount > 0` and a valid `job_handle`,
// and `sum(amounts) == pg->m_nPopAmount`).
inline bool is_table_1f0_steady_fast(
    const uint8_t* pg,
    int32_t        pop_amt,
    const uint8_t* job_pool,
    uint8_t*       null_job,
    uint32_t       cached_valid_job_h) noexcept
{
    const uint8_t* tbl1f0 = pg + pop_daily_rva::kPgJobTable1f0Off;
    const auto*    vt1f0  = *reinterpret_cast<const uintptr_t* const*>(tbl1f0);
    if (!vt1f0) return false;
    if (vt1f0[3] != g_s8c.va_vt_table1f0_key_valid ||
        vt1f0[7] != g_s8c.va_vt_proptable_get_keys ||
        vt1f0[8] != g_s8c.va_vt_proptable_get_keys)
    {
        return false;
    }

    const int32_t amt_cnt = *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0AmtsSizeOff);
    const int32_t key_cnt = *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0KeysSizeOff);
    if (key_cnt < 0 || amt_cnt != key_cnt) return false;

    if (key_cnt == 0) {
        return pop_amt == 0;
    }

    const int32_t*  amts = *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob1f0AmtsDataOff);
    const uint32_t* keys = *reinterpret_cast<const uint32_t* const*>(pg + pop_daily_rva::kPgJob1f0KeysDataOff);
    if (!amts || !keys) return false;

    uint32_t sum_u32    = 0u;
    uint32_t last_job_h = cached_valid_job_h;

    for (int32_t i = 0; i < key_cnt; ++i) {
        const int32_t a = amts[i];
        if (a <= 0) return false;

        const uint32_t job_h = keys[i];
        // Exact mirror of 0x00737070: -1 (unemployed) is always valid; else check CPopJobPool::IsValid
        if (job_h != 0xFFFFFFFFu && job_h != last_job_h) {
            uint8_t* job = resolve_pool_entity_exact<pop_daily_rva::kPopJobHandleOff>(
                job_pool, null_job, job_h);
            if (!call_vt_is_valid(job)) {
                return false;
            }
            last_job_h = job_h;
        }
        sum_u32 += static_cast<uint32_t>(a);
    }

    return static_cast<int32_t>(sum_u32) == pop_amt;
}

// Returns true iff `0x00747610(pg)` (called when `[scratch + 0x30] == 0`) has
// zero jobs/entries to clear and executes zero memory writes.
inline bool is_nonworking_pop_already_clear(const uint8_t* pg) noexcept {
    if (*reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0KeysSizeOff) != 0) return false;
    if (*reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0KeysSizeOff) != 0) return false;
    if (*reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgHash370CountOff) > 0) return false;
    if (!is_proptable_get_keys_standard(pg + pop_daily_rva::kPgJobTable1f0Off)) return false;
    if (!is_proptable_get_keys_standard(pg + pop_daily_rva::kPgJobCatTable2b0Off)) return false;
    return true;
}

// ============================================================================
// S8C1 Shadow Verifier for Pure Zero-Write Fast-Skips (`MTS_S8_DAILY_VERIFY`)
// ============================================================================
struct TableArraySnapshot {
    static constexpr int32_t kInlineCap = 16;
    int32_t  amt_cnt = 0;
    int32_t  key_cnt = 0;
    size_t   key_stride = 4;
    int32_t  inline_amts[kInlineCap]{};
    uint8_t  inline_keys[kInlineCap * 16]{};
    std::vector<int32_t> heap_amts;
    std::vector<uint8_t> heap_keys;

    void capture(const int32_t* amts, int32_t n_amts, const void* keys, int32_t n_keys, size_t kstride) {
        amt_cnt    = (n_amts > 0 && amts) ? n_amts : 0;
        key_cnt    = (n_keys > 0 && keys) ? n_keys : 0;
        key_stride = kstride;
        if (amt_cnt > 0) {
            if (amt_cnt <= kInlineCap) {
                std::memcpy(inline_amts, amts, static_cast<size_t>(amt_cnt) * sizeof(int32_t));
            } else {
                heap_amts.assign(amts, amts + amt_cnt);
            }
        }
        if (key_cnt > 0) {
            const size_t kbytes = static_cast<size_t>(key_cnt) * kstride;
            if (key_cnt <= kInlineCap && kstride <= 16u) {
                std::memcpy(inline_keys, keys, kbytes);
            } else {
                const auto* kb = static_cast<const uint8_t*>(keys);
                heap_keys.assign(kb, kb + kbytes);
            }
        }
    }

    bool matches(const int32_t* amts, int32_t n_amts, const void* keys, int32_t n_keys) const noexcept {
        const int32_t cur_a = (n_amts > 0 && amts) ? n_amts : 0;
        const int32_t cur_k = (n_keys > 0 && keys) ? n_keys : 0;
        if (cur_a != amt_cnt || cur_k != key_cnt) return false;
        if (amt_cnt > 0) {
            const int32_t* ref_a = (amt_cnt <= kInlineCap) ? inline_amts : heap_amts.data();
            if (std::memcmp(ref_a, amts, static_cast<size_t>(amt_cnt) * sizeof(int32_t)) != 0) return false;
        }
        if (key_cnt > 0) {
            const size_t kbytes = static_cast<size_t>(key_cnt) * key_stride;
            const uint8_t* ref_k = (key_cnt <= kInlineCap && key_stride <= 16u) ? inline_keys : heap_keys.data();
            if (std::memcmp(ref_k, keys, kbytes) != 0) return false;
        }
        return true;
    }
};

void verify_s8c1_zero_write_skip(void* pop_group, void* scratch, const char* tag) {
    PopDailyFn orig_fn = g_s8c.test_mode ? g_s8c.test_env.orig_daily_serial : g_s8c.orig_daily_serial;
    if (!orig_fn) return;

    g_s8c.verify_checks.fetch_add(1u, std::memory_order_relaxed);

    const auto* pg = static_cast<const uint8_t*>(pop_group);
    const auto* sc = static_cast<const uint8_t*>(scratch);

    uint8_t snap_pg[pop_daily_rva::kPopGroupByteSize];
    uint8_t snap_sc[pop_daily_rva::kPopDailyScratchStride];
    std::memcpy(snap_pg, pg, sizeof(snap_pg));
    std::memcpy(snap_sc, sc, sizeof(snap_sc));

    TableArraySnapshot snap_1f0{};
    snap_1f0.capture(
        *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob1f0AmtsDataOff),
        *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0AmtsSizeOff),
        *reinterpret_cast<const void* const*>(pg + pop_daily_rva::kPgJob1f0KeysDataOff),
        *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0KeysSizeOff),
        sizeof(uint32_t));

    TableArraySnapshot snap_2b0{};
    snap_2b0.capture(
        *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob2b0AmtsDataOff),
        *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0AmtsSizeOff),
        *reinterpret_cast<const void* const*>(pg + pop_daily_rva::kPgJob2b0KeysDataOff),
        *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0KeysSizeOff),
        16u);

    const uint32_t rng_before = read_global_rng_count();

    orig_fn(pop_group, scratch);

    const uint32_t rng_after = read_global_rng_count();
    const bool pg_ok  = (std::memcmp(snap_pg, pg, sizeof(snap_pg)) == 0);
    const bool sc_ok  = (std::memcmp(snap_sc, sc, sizeof(snap_sc)) == 0);
    const bool t1_ok  = snap_1f0.matches(
        *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob1f0AmtsDataOff),
        *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0AmtsSizeOff),
        *reinterpret_cast<const void* const*>(pg + pop_daily_rva::kPgJob1f0KeysDataOff),
        *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0KeysSizeOff));
    const bool t2_ok  = snap_2b0.matches(
        *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob2b0AmtsDataOff),
        *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0AmtsSizeOff),
        *reinterpret_cast<const void* const*>(pg + pop_daily_rva::kPgJob2b0KeysDataOff),
        *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0KeysSizeOff));
    const bool rng_ok = (rng_after == rng_before);

    if (!pg_ok || !sc_ok || !t1_ok || !t2_ok || !rng_ok) {
        g_s8c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
        if (g_s8c.verify_logs.fetch_add(1u, std::memory_order_relaxed) < 16u) {
            s8c_logf(
                "[stellaris_mt][S8C1][VERIFY-FAIL] %s mismatch on pg=%p (pg_ok=%d sc_ok=%d t1f0_ok=%d t2b0_ok=%d rng=%u->%u)",
                tag, pop_group, pg_ok ? 1 : 0, sc_ok ? 1 : 0, t1_ok ? 1 : 0, t2_ok ? 1 : 0, rng_before, rng_after);
        }
    }
}

void verify_s8c1_table_subskip(void* pop_group, bool verify_2b0) {
    g_s8c.verify_checks.fetch_add(1u, std::memory_order_relaxed);

    const auto* pg = static_cast<const uint8_t*>(pop_group);
    uint8_t snap_pg[pop_daily_rva::kPopGroupByteSize];
    std::memcpy(snap_pg, pg, sizeof(snap_pg));

    TableArraySnapshot snap_tbl{};
    if (verify_2b0) {
        snap_tbl.capture(
            *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob2b0AmtsDataOff),
            *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0AmtsSizeOff),
            *reinterpret_cast<const void* const*>(pg + pop_daily_rva::kPgJob2b0KeysDataOff),
            *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0KeysSizeOff),
            16u);
        SyncJobCatCounts2b0Fn fn2b0 = g_s8c.test_mode ? g_s8c.test_env.fn_sync_job_cat_2b0 : g_s8c.fn_sync_job_cat_2b0;
        if (fn2b0) {
            fn2b0(pop_group, static_cast<uint8_t*>(pop_group) + pop_daily_rva::kPgJobCatTable2b0Off);
        }
    } else {
        snap_tbl.capture(
            *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob1f0AmtsDataOff),
            *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0AmtsSizeOff),
            *reinterpret_cast<const void* const*>(pg + pop_daily_rva::kPgJob1f0KeysDataOff),
            *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0KeysSizeOff),
            sizeof(uint32_t));
        SyncJobCounts1f0Fn fn1f0 = g_s8c.test_mode ? g_s8c.test_env.fn_sync_job_counts_1f0 : g_s8c.fn_sync_job_counts_1f0;
        if (fn1f0) {
            fn1f0(pop_group);
        }
    }

    const bool pg_ok  = (std::memcmp(snap_pg, pg, sizeof(snap_pg)) == 0);
    const bool tbl_ok = verify_2b0
        ? snap_tbl.matches(
              *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob2b0AmtsDataOff),
              *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0AmtsSizeOff),
              *reinterpret_cast<const void* const*>(pg + pop_daily_rva::kPgJob2b0KeysDataOff),
              *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob2b0KeysSizeOff))
        : snap_tbl.matches(
              *reinterpret_cast<const int32_t* const*>(pg + pop_daily_rva::kPgJob1f0AmtsDataOff),
              *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0AmtsSizeOff),
              *reinterpret_cast<const void* const*>(pg + pop_daily_rva::kPgJob1f0KeysDataOff),
              *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgJob1f0KeysSizeOff));

    if (!pg_ok || !tbl_ok) {
        g_s8c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
        if (g_s8c.verify_logs.fetch_add(1u, std::memory_order_relaxed) < 16u) {
            s8c_logf("[stellaris_mt][S8C1][VERIFY-FAIL] partial %s steady-skip mismatch on pg=%p",
                     verify_2b0 ? "table_2b0" : "table_1f0", pop_group);
        }
    }
}

// ============================================================================
// S8C1 Detour: CPopGroup::DailyUpdateSerial (0x0073cb50)
// ============================================================================
void __fastcall hk_pop_group_daily_serial(void* pop_group, void* scratch) {
    PopDailyFn orig_fn = g_s8c.test_mode ? g_s8c.test_env.orig_daily_serial : g_s8c.orig_daily_serial;
    if (!pop_group || !scratch || !g_s8c.enable_serial) {
        if (orig_fn) orig_fn(pop_group, scratch);
        return;
    }

    S8cThreadSlot* ts = get_tls_slot();
    ++ts->serial_calls;

    auto* pg = static_cast<uint8_t*>(pop_group);
    auto* sc = static_cast<uint8_t*>(scratch);

    // 1. Resolve colony in CColonyPool & check (colony + 8)->vt[1]() (0x73cb71..0x73cbc2)
    const uint32_t col_h  = *reinterpret_cast<const uint32_t*>(pg + pop_daily_rva::kPgColonyHandleOff);
    uint8_t*       colony = resolve_pool_entity_exact<pop_daily_rva::kColonyHandleOff>(
        get_colony_pool(), get_null_colony(), col_h);

    if (!call_vt_is_valid(colony ? (colony + pop_daily_rva::kColonyVtableSubObjOff) : nullptr)) {
        ++ts->serial_invalid_colony_skips;
        if (should_verify_now()) {
            verify_s8c1_zero_write_skip(pop_group, scratch, "invalid_colony_skip");
        }
        return;
    }

    // 2. Check dirty bits & guarded-devirtualized shifted pop count (0x73cbc3..0x73ce2a)
    const uint16_t w274        = *reinterpret_cast<const uint16_t*>(sc + pop_daily_rva::kScratchDirtyMaskOff);
    const uint16_t serial_bits = static_cast<uint16_t>(w274 & pop_daily_rva::kSerialDirtyAllMask);
    const bool     has_shifted = eval_scratch_250_shifted_positive(sc, ts);

    // Forward rare ethic-shift / faction-change mutations (< 0.2% of pop-days:
    // bit 0, bit 3, bit 5, bit 6, or shifted_250) cleanly to orig_0x0073cb50.
    if (has_shifted || (serial_bits & ~pop_daily_rva::kSerialDirtyBit7Only) != 0u) {
        ++ts->serial_rare_dirty_fallbacks;
        if (orig_fn) orig_fn(pop_group, scratch);
        return;
    }

    // From here on, bit 0 == 0, bit 3 == 0, bit 5 == 0, bit 6 == 0, and !has_shifted!
    // Vanilla's unconditional `rbx = 0x0073cfa0(pg)` (`GetOwnerCountry` @ 0x73ce2e)
    // is 100.000% dead code on every path below because `rbx` is only read inside `if (bit 6)`.
    ++ts->serial_owner_country_elided;

    // 3. Non-working pop group branch (`[scratch + 0x30] == 0` @ 0x73ce36..0x73ce48)
    if (sc[pop_daily_rva::kScratchCanWorkJobsOff] == 0u) {
        if (is_nonworking_pop_already_clear(pg)) {
            ++ts->serial_nonworking_empty_skips;
            if (should_verify_now()) {
                verify_s8c1_zero_write_skip(pop_group, scratch, "nonworking_empty_skip");
            }
            return;
        }
        ClearNonWorkingJobsFn fn_clear =
            g_s8c.test_mode ? g_s8c.test_env.fn_clear_nonworking_jobs : g_s8c.fn_clear_nonworking_jobs;
        if (fn_clear) {
            ++ts->serial_nonworking_clears;
            fn_clear(pop_group);
        } else if (orig_fn) {
            orig_fn(pop_group, scratch);
        }
        return;
    }

    // 4. Staggered 30-day `bit 7`-only commit (`0x73ce50..0x73ce8b`)
    const bool had_bit7 = (serial_bits == pop_daily_rva::kSerialDirtyBit7Only);
    if (had_bit7) {
        CopyTableFn fn_cat  = g_s8c.test_mode ? g_s8c.test_env.fn_copy_job_cat_table : g_s8c.fn_copy_job_cat_table;
        CopyTableFn fn_hash = g_s8c.test_mode ? g_s8c.test_env.fn_copy_hash_390      : g_s8c.fn_copy_hash_390;
        if (!fn_cat || !fn_hash) {
            if (orig_fn) orig_fn(pop_group, scratch);
            return;
        }
        fn_cat(pg + pop_daily_rva::kPgJobCatTable2b0Off, sc + pop_daily_rva::kScratchJobCat110Off);
        fn_hash(pg + pop_daily_rva::kPgHash370Off,       sc + pop_daily_rva::kScratchHash1d0Off);
        *reinterpret_cast<uint16_t*>(sc + pop_daily_rva::kScratchDirtyMaskOff) =
            static_cast<uint16_t>(w274 & 0xFF7Fu);
        ++ts->serial_bit7_fast_commits;
    }

    // 5. Steady-state demographic table validation (`0x00747870` on pg+0x2b0, `0x007477d0` on pg+0x1f0)
    const int32_t  pop_amt       = *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgPopAmountOff);
    const uint8_t* job_pool      = get_pop_job_pool();
    uint8_t*       null_job      = get_null_pop_job();
    const uint8_t* null_job_type = get_null_job_type();

    uint32_t last_valid_job_h = 0xFFFFFFFFu;
    const bool steady_2b0 = is_table_2b0_steady_fast(
        pg, pop_amt, job_pool, null_job, null_job_type, &last_valid_job_h);
    const bool steady_1f0 = is_table_1f0_steady_fast(
        pg, pop_amt, job_pool, null_job, last_valid_job_h);

    if (steady_2b0 && steady_1f0) {
        if (!had_bit7) {
            ++ts->serial_steady_fast_skips;
            if (should_verify_now()) {
                verify_s8c1_zero_write_skip(pop_group, scratch, "steady_fast_skip");
            }
        } else if (should_verify_now()) {
            verify_s8c1_table_subskip(pop_group, true);
            verify_s8c1_table_subskip(pop_group, false);
        }
        return;
    }

    ++ts->serial_partial_table_resyncs;
    const bool do_verify = should_verify_now();

    if (!steady_2b0) {
        SyncJobCatCounts2b0Fn fn2b0 =
            g_s8c.test_mode ? g_s8c.test_env.fn_sync_job_cat_2b0 : g_s8c.fn_sync_job_cat_2b0;
        if (fn2b0) {
            fn2b0(pop_group, pg + pop_daily_rva::kPgJobCatTable2b0Off);
        } else if (orig_fn && !had_bit7) {
            orig_fn(pop_group, scratch);
            return;
        }
    } else if (do_verify) {
        verify_s8c1_table_subskip(pop_group, true);
    }

    if (!steady_1f0) {
        SyncJobCounts1f0Fn fn1f0 =
            g_s8c.test_mode ? g_s8c.test_env.fn_sync_job_counts_1f0 : g_s8c.fn_sync_job_counts_1f0;
        if (fn1f0) {
            fn1f0(pop_group);
        } else if (orig_fn && !had_bit7 && steady_2b0) {
            orig_fn(pop_group, scratch);
            return;
        }
    } else if (do_verify) {
        verify_s8c1_table_subskip(pop_group, false);
    }
}

// ============================================================================
// S8C2 Helpers & Detour: CPopGroup::DailyPrePass2 (0x0073c720)
// ============================================================================
inline void mark_pg_modnode_dirty_exact(uint8_t* pg) noexcept {
    const int32_t node_id = *reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgModNodeIdOff);
    if (node_id == -1) return;

    ModNodePropDirtyFn   fn_prop = g_s8c.test_mode ? g_s8c.test_env.fn_modnode_prop_dirty   : g_s8c.fn_modnode_prop_dirty;
    ModMgrEnqueueDirtyFn fn_enq  = g_s8c.test_mode ? g_s8c.test_env.fn_modmgr_enqueue_dirty : g_s8c.fn_modmgr_enqueue_dirty;
    if (!fn_prop || !fn_enq) return;

    _InterlockedExchange8(reinterpret_cast<volatile char*>(pg + pop_daily_rva::kPgModNodeDirtyOff), 1);
    fn_prop(pg + pop_daily_rva::kPgModNodeOff, 0xFFFFFFFFu);

    const uint8_t* node_vptr = *reinterpret_cast<const uint8_t* const*>(pg + pop_daily_rva::kPgModNodeOff);
    const uint32_t type_id   = node_vptr ? *reinterpret_cast<const uint32_t*>(node_vptr + 0x08u) : 0u;
    fn_enq(get_mod_node_mgr(), node_id, type_id);
}

inline int32_t lookup_colony_species_slave_count(const uint8_t* colony, uint32_t species_h) noexcept {
    if (!colony) return 0;
    const int32_t count = *reinterpret_cast<const int32_t*>(colony + pop_daily_rva::kColonySlaveSpeciesCountOff);
    if (count <= 0) return 0;
    const uint8_t* base = *reinterpret_cast<const uint8_t* const*>(colony + pop_daily_rva::kColonySlaveSpeciesDataOff);
    if (!base) return 0;
    for (int32_t i = 0; i < count; ++i) {
        const uint8_t* entry = base + static_cast<size_t>(i) * 12u;
        if (*reinterpret_cast<const uint32_t*>(entry + 8u) == species_h) {
            return *reinterpret_cast<const int32_t*>(entry + 4u);
        }
    }
    return 0;
}

SlaverCountryState query_country_slaver_state(
    const uint8_t* colony,
    uint32_t       col_h,
    uint32_t       date_ticks,
    bool           allow_tls_cache,
    S8cThreadSlot* ts) noexcept
{
    if (!colony) return SlaverCountryState::kNoSlaverMult;

    const uint64_t coord_val = *reinterpret_cast<const uint64_t*>(colony + pop_daily_rva::kColonyCoordOff);
    ColonySlaverCacheSlot* col_slot = nullptr;

    if (allow_tls_cache) {
        const size_t cidx = static_cast<size_t>(mix64(col_h)) & (S8cThreadSlot::kColonyCacheCap - 1u);
        col_slot = &ts->colony_cache[cidx];
        if (col_slot->state != SlaverCountryState::kUnknown &&
            col_slot->date_ticks == date_ticks &&
            col_slot->colony_h == col_h &&
            col_slot->colony_ptr == colony &&
            col_slot->coord_val == coord_val)
        {
            return col_slot->state;
        }
    }

    PlanetGetCoordObjFn fn_coord  = g_s8c.test_mode ? g_s8c.test_env.fn_planet_get_coord : g_s8c.fn_planet_get_coord;
    ModValueLookupFn    fn_lookup = g_s8c.test_mode ? g_s8c.test_env.fn_mod_value_lookup : g_s8c.fn_mod_value_lookup;
    if (!fn_coord || !fn_lookup) {
        // Without helper pointers, treat as potentially active so caller invokes exact fn_calc_slaver_guilds.
        return SlaverCountryState::kHasSlaverMult;
    }

    SlaverCountryState resolved = SlaverCountryState::kNoSlaverMult;
    void* planet = fn_coord(coord_val);
    if (planet) {
        const auto* planet_vt = *reinterpret_cast<const uintptr_t* const*>(planet);
        if (planet_vt && planet_vt[0x58u / 8u]) {
            uint32_t owner_h = 0xFFFFFFFFu;
            const uint32_t* p_owner =
                reinterpret_cast<PlanetGetOwnerSretFn>(planet_vt[0x58u / 8u])(planet, &owner_h);
            if (p_owner) owner_h = *p_owner;

            uint8_t* country = resolve_pool_entity_exact<pop_daily_rva::kCountryHandleOff>(
                get_country_pool(), get_null_country(), owner_h);
            if (country && call_vt_is_valid(country + pop_daily_rva::kCountryVtableSubObjOff)) {
                const int32_t* mod_ids = *reinterpret_cast<const int32_t* const*>(
                    country + pop_daily_rva::kCountryModIdsDataOff);
                const int32_t  mod_cnt = *reinterpret_cast<const int32_t*>(
                    country + pop_daily_rva::kCountryModIdsCountOff);

                CountrySlaverCacheSlot* k_slot = nullptr;
                bool country_hit = false;
                if (allow_tls_cache) {
                    const size_t kidx = static_cast<size_t>(mix64(reinterpret_cast<uintptr_t>(country))) &
                                        (S8cThreadSlot::kCountryCacheCap - 1u);
                    k_slot = &ts->country_cache[kidx];
                    if (k_slot->state != SlaverCountryState::kUnknown &&
                        k_slot->date_ticks == date_ticks &&
                        k_slot->country_ptr == country &&
                        k_slot->mod_ids_ptr == mod_ids &&
                        k_slot->mod_ids_cnt == mod_cnt)
                    {
                        resolved    = k_slot->state;
                        country_hit = true;
                    }
                }

                if (!country_hit) {
                    int64_t mult_fp = 0;
                    fn_lookup(country + pop_daily_rva::kCountryModifierOff,
                              &mult_fp,
                              pop_daily_rva::kModCountryPopEnslavedMultId);
                    resolved = (mult_fp > 0) ? SlaverCountryState::kHasSlaverMult
                                             : SlaverCountryState::kNoSlaverMult;
                    if (k_slot) {
                        k_slot->date_ticks  = date_ticks;
                        k_slot->country_ptr = country;
                        k_slot->mod_ids_ptr = mod_ids;
                        k_slot->mod_ids_cnt = mod_cnt;
                        k_slot->state       = resolved;
                    }
                }
            }
        }
    }

    if (col_slot) {
        col_slot->date_ticks = date_ticks;
        col_slot->colony_h   = col_h;
        col_slot->colony_ptr = colony;
        col_slot->coord_val  = coord_val;
        col_slot->state      = resolved;
    }
    return resolved;
}

uint8_t eval_prepass2_slaver_bit(uint8_t* pg, S8cThreadSlot* ts, bool* out_fast_skipped) noexcept {
    *out_fast_skipped = false;

    // 1. O(1) category rank pre-gate (0x007487b2..0x007487c5):
    //    Rulers / Gestalts / non-eligible strata (`rank > *0x0335a480`) always return 0.
    const uint8_t* cat = *reinterpret_cast<const uint8_t* const*>(pg + pop_daily_rva::kPgCategoryPtrOff);
    if (cat != nullptr) {
        const int32_t cat_rank = *reinterpret_cast<const int32_t*>(cat + pop_daily_rva::kPopCategoryRankOff);
        if (cat_rank > get_slave_eligible_max_rank()) {
            ++ts->prepass2_rank_slaver_skips;
            *out_fast_skipped = true;
            return 0u;
        }
    }

    // 2. Resolve colony once (needed by both fast country check and active fallback)
    const uint32_t col_h  = *reinterpret_cast<const uint32_t*>(pg + pop_daily_rva::kPgColonyHandleOff);
    const uint8_t* colony = resolve_pool_entity_exact<pop_daily_rva::kColonyHandleOff>(
        get_colony_pool(), get_null_colony(), col_h);

    const uint8_t* gs = get_game_state();
    const uint32_t date_ticks = gs ? *reinterpret_cast<const uint32_t*>(gs + pop_daily_rva::kGameStateDateTicksOff) : 0u;
    const bool allow_cache = (gs != nullptr) && is_in_parallel_block();

    const SlaverCountryState st = query_country_slaver_state(colony, col_h, date_ticks, allow_cache, ts);
    if (st == SlaverCountryState::kNoSlaverMult) {
        ++ts->prepass2_cached_noslaver_skips;
        *out_fast_skipped = true;
        return 0u;
    }

    // 3. Active Slaver Guilds / Indentured Assets empire (`country_pop_enslaved_mult > 0`):
    //    Compute exact per-colony enslaved species count and delegate to exact 0x007486f0.
    ++ts->prepass2_active_slaver_evals;
    const uint32_t sp_h      = *reinterpret_cast<const uint32_t*>(pg + pop_daily_rva::kPgSpeciesHandleOff);
    const int32_t  slave_cnt = lookup_colony_species_slave_count(colony, sp_h);
    CalcSlaverGuildsFn fn_slaver =
        g_s8c.test_mode ? g_s8c.test_env.fn_calc_slaver_guilds : g_s8c.fn_calc_slaver_guilds;
    return fn_slaver ? (fn_slaver(pg, slave_cnt) != 0u ? 1u : 0u) : 0u;
}

void __fastcall hk_pop_group_daily_prepass2(void* pop_group, void* scratch) {
    PopDailyFn orig_fn = g_s8c.test_mode ? g_s8c.test_env.orig_daily_prepass2 : g_s8c.orig_daily_prepass2;
    if (!pop_group || !scratch || !g_s8c.enable_prepass2) {
        if (orig_fn) orig_fn(pop_group, scratch);
        return;
    }

    CopyTableFn        fn_hash  = g_s8c.test_mode ? g_s8c.test_env.fn_copy_hash_390         : g_s8c.fn_copy_hash_390;
    TickTimedModsFn    fn_timed = g_s8c.test_mode ? g_s8c.test_env.fn_tick_timed_mods       : g_s8c.fn_tick_timed_mods;
    ModNodePropDirtyFn fn_prop  = g_s8c.test_mode ? g_s8c.test_env.fn_modnode_prop_dirty    : g_s8c.fn_modnode_prop_dirty;
    ModMgrEnqueueDirtyFn fn_enq = g_s8c.test_mode ? g_s8c.test_env.fn_modmgr_enqueue_dirty  : g_s8c.fn_modmgr_enqueue_dirty;

    auto*       pg = static_cast<uint8_t*>(pop_group);
    const auto* sc = static_cast<const uint8_t*>(scratch);

    const int64_t s0 = *reinterpret_cast<const int64_t*>(sc + pop_daily_rva::kScratchStat0Off);
    const int64_t s1 = *reinterpret_cast<const int64_t*>(sc + pop_daily_rva::kScratchStat1Off);
    const int64_t s2 = *reinterpret_cast<const int64_t*>(sc + pop_daily_rva::kScratchStat2Off);
    const int64_t s3 = *reinterpret_cast<const int64_t*>(sc + pop_daily_rva::kScratchStat3Off);

    int64_t* const p840 = reinterpret_cast<int64_t*>(pg + pop_daily_rva::kPgCachedStat0Off);
    int64_t* const p848 = reinterpret_cast<int64_t*>(pg + pop_daily_rva::kPgCachedStat1Off);
    int64_t* const p850 = reinterpret_cast<int64_t*>(pg + pop_daily_rva::kPgCachedStat2Off);
    int64_t* const p858 = reinterpret_cast<int64_t*>(pg + pop_daily_rva::kPgCachedStat3Off);

    const bool stats03_changed = (*p840 != s0) || (*p848 != s1) || (*p850 != s2) || (*p858 != s3);
    const bool hash_nonempty   = (*reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgHash390CountOff) != 0) ||
                                 (*reinterpret_cast<const int32_t*>(sc + pop_daily_rva::kScratchHash1f0CountOff) != 0);
    const bool timed_nonempty  = (*reinterpret_cast<const int32_t*>(pg + pop_daily_rva::kPgTimedMods420SizeOff) > 0);
    const uint16_t w274        = *reinterpret_cast<const uint16_t*>(sc + pop_daily_rva::kScratchDirtyMaskOff);
    const bool bit2_dirty      = ((w274 & 0x0004u) != 0u);

    // If any dirty-node or non-empty container helper is required in a minimal test env
    // that omitted those function pointers, delegate cleanly to orig_fn.
    if (((stats03_changed || bit2_dirty) && (!fn_prop || !fn_enq)) ||
        (hash_nonempty && !fn_hash) ||
        (timed_nonempty && !fn_timed))
    {
        if (orig_fn) orig_fn(pop_group, scratch);
        return;
    }

    S8cThreadSlot* ts = get_tls_slot();
    ++ts->prepass2_calls;

    const bool quiet_scalars_only = (!stats03_changed && !hash_nonempty && !timed_nonempty && !bit2_dirty);
    const bool do_verify          = should_verify_now();

    // Save baseline scalars for full quiet-path shadow verification against orig_0x0073c720
    const uint8_t  old_120 = pg[pop_daily_rva::kPgModNodeDirtyOff];
    const uint16_t old_188 = *reinterpret_cast<const uint16_t*>(pg + pop_daily_rva::kPgFlagsOff);
    const uint32_t old_3ac = *reinterpret_cast<const uint32_t*>(pg + pop_daily_rva::kPgHash390LoadFactorOff);
    const int64_t  old_860 = *reinterpret_cast<const int64_t*>(pg + pop_daily_rva::kPgCachedStat4Off);
    const int64_t  old_868 = *reinterpret_cast<const int64_t*>(pg + pop_daily_rva::kPgCachedStat5Off);

    // 1. Sync cached stats 0..3 (+0x840..+0x858) & propagate dirty CModifierNode (0x73c742..0x73c859)
    if (stats03_changed) {
        if (*p840 != s0) { *p840 = s0; mark_pg_modnode_dirty_exact(pg); }
        if (*p848 != s1) { *p848 = s1; mark_pg_modnode_dirty_exact(pg); }
        if (*p850 != s2) { *p850 = s2; mark_pg_modnode_dirty_exact(pg); }
        if (*p858 != s3) { *p858 = s3; mark_pg_modnode_dirty_exact(pg); }
    }

    // 2. Sync pop modifier hash table pg+0x390 <- scratch+0x1f0 (0x73c85a..0x73c86c)
    if (!hash_nonempty) {
        ++ts->prepass2_empty_hash_skips;
        const uint32_t lf = *reinterpret_cast<const uint32_t*>(sc + pop_daily_rva::kScratchHash1f0LoadFactorOff);
        if (old_3ac != lf) {
            *reinterpret_cast<uint32_t*>(pg + pop_daily_rva::kPgHash390LoadFactorOff) = lf;
        } else {
            ++ts->prepass2_rfo_writes_avoided;
        }
    } else {
        fn_hash(pg + pop_daily_rva::kPgHash390Off, sc + pop_daily_rva::kScratchHash1f0Off);
    }

    // 3. Sync cached stats 4..5 (+0x860..+0x868) with Zero-RFO read-before-write & tick timed mods (+0x420)
    const int64_t s4 = *reinterpret_cast<const int64_t*>(sc + pop_daily_rva::kScratchStat4Off);
    const int64_t s5 = *reinterpret_cast<const int64_t*>(sc + pop_daily_rva::kScratchStat5Off);
    if (old_860 != s4) {
        *reinterpret_cast<int64_t*>(pg + pop_daily_rva::kPgCachedStat4Off) = s4;
    } else {
        ++ts->prepass2_rfo_writes_avoided;
    }
    if (old_868 != s5) {
        *reinterpret_cast<int64_t*>(pg + pop_daily_rva::kPgCachedStat5Off) = s5;
    } else {
        ++ts->prepass2_rfo_writes_avoided;
    }

    if (!timed_nonempty) {
        ++ts->prepass2_empty_timed_mod_skips;
    } else if (fn_timed(pg + pop_daily_rva::kPgTimedMods420Off) != 0u) {
        mark_pg_modnode_dirty_exact(pg);
    }

    // 4. Update pre-slaver flag bits 5 (0x0020 <- bit 4 of w274) and 11 (0x0800 <- bit 8 of w274)
    uint16_t cur_flags = *reinterpret_cast<const uint16_t*>(pg + pop_daily_rva::kPgFlagsOff);
    uint16_t mid_flags = static_cast<uint16_t>(cur_flags & ~(0x0020u | 0x0800u));
    if ((w274 & 0x0010u) != 0u) mid_flags = static_cast<uint16_t>(mid_flags | 0x0020u);
    if ((w274 & 0x0100u) != 0u) mid_flags = static_cast<uint16_t>(mid_flags | 0x0800u);

    if (mid_flags != cur_flags) {
        *reinterpret_cast<uint16_t*>(pg + pop_daily_rva::kPgFlagsOff) = mid_flags;
        cur_flags = mid_flags;
    } else {
        ++ts->prepass2_rfo_writes_avoided;
    }

    if (bit2_dirty) {
        mark_pg_modnode_dirty_exact(pg);
    }

    // 5. Evaluate Slaver-Guilds enslavement bit (0x0004) + dirty bit 1 (0x0002) (0x73c956..0x73ca4f)
    bool slaver_fast_skipped = false;
    uint8_t slaver_bit = eval_prepass2_slaver_bit(pg, ts, &slaver_fast_skipped);

    uint16_t final_flags = static_cast<uint16_t>(cur_flags & ~(0x0004u | 0x0002u));
    if (slaver_bit != 0u)       final_flags = static_cast<uint16_t>(final_flags | 0x0004u);
    if ((w274 & 0x0002u) != 0u) final_flags = static_cast<uint16_t>(final_flags | 0x0002u);

    if (final_flags != cur_flags) {
        *reinterpret_cast<uint16_t*>(pg + pop_daily_rva::kPgFlagsOff) = final_flags;
    } else {
        ++ts->prepass2_rfo_writes_avoided;
    }

    // 6. Live Shadow Verification (`MTS_S8_DAILY_VERIFY`)
    if (do_verify) {
        if (quiet_scalars_only && orig_fn) {
            g_s8c.verify_checks.fetch_add(1u, std::memory_order_relaxed);

            const uint8_t  fast_120 = pg[pop_daily_rva::kPgModNodeDirtyOff];
            const uint16_t fast_188 = *reinterpret_cast<const uint16_t*>(pg + pop_daily_rva::kPgFlagsOff);
            const uint32_t fast_3ac = *reinterpret_cast<const uint32_t*>(pg + pop_daily_rva::kPgHash390LoadFactorOff);
            const int64_t  fast_860 = *reinterpret_cast<const int64_t*>(pg + pop_daily_rva::kPgCachedStat4Off);
            const int64_t  fast_868 = *reinterpret_cast<const int64_t*>(pg + pop_daily_rva::kPgCachedStat5Off);

            // Restore pre-call scalars and run exact orig_0x0073c720
            pg[pop_daily_rva::kPgModNodeDirtyOff] = old_120;
            *reinterpret_cast<uint16_t*>(pg + pop_daily_rva::kPgFlagsOff)             = old_188;
            *reinterpret_cast<uint32_t*>(pg + pop_daily_rva::kPgHash390LoadFactorOff) = old_3ac;
            *reinterpret_cast<int64_t*>(pg + pop_daily_rva::kPgCachedStat4Off)        = old_860;
            *reinterpret_cast<int64_t*>(pg + pop_daily_rva::kPgCachedStat5Off)        = old_868;

            const uint32_t rng_before = read_global_rng_count();
            orig_fn(pop_group, scratch);
            const uint32_t rng_after  = read_global_rng_count();

            const bool ok =
                (pg[pop_daily_rva::kPgModNodeDirtyOff] == fast_120) &&
                (*reinterpret_cast<const uint16_t*>(pg + pop_daily_rva::kPgFlagsOff) == fast_188) &&
                (*reinterpret_cast<const uint32_t*>(pg + pop_daily_rva::kPgHash390LoadFactorOff) == fast_3ac) &&
                (*reinterpret_cast<const int64_t*>(pg + pop_daily_rva::kPgCachedStat4Off) == fast_860) &&
                (*reinterpret_cast<const int64_t*>(pg + pop_daily_rva::kPgCachedStat5Off) == fast_868) &&
                (rng_after == rng_before);

            if (!ok) {
                g_s8c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                if (g_s8c.verify_logs.fetch_add(1u, std::memory_order_relaxed) < 16u) {
                    s8c_logf(
                        "[stellaris_mt][S8C2][VERIFY-FAIL] PrePass2 mismatch on pg=%p (fast_flags=0x%04x ref_flags=0x%04x)",
                        pop_group,
                        static_cast<unsigned>(fast_188),
                        static_cast<unsigned>(*reinterpret_cast<const uint16_t*>(pg + pop_daily_rva::kPgFlagsOff)));
                }
            }
        } else if (slaver_fast_skipped) {
            CalcSlaverGuildsFn fn_slaver =
                g_s8c.test_mode ? g_s8c.test_env.fn_calc_slaver_guilds : g_s8c.fn_calc_slaver_guilds;
            if (fn_slaver) {
                g_s8c.verify_checks.fetch_add(1u, std::memory_order_relaxed);
                const uint32_t col_h  = *reinterpret_cast<const uint32_t*>(pg + pop_daily_rva::kPgColonyHandleOff);
                const uint8_t* colony = resolve_pool_entity_exact<pop_daily_rva::kColonyHandleOff>(
                    get_colony_pool(), get_null_colony(), col_h);
                const uint32_t sp_h      = *reinterpret_cast<const uint32_t*>(pg + pop_daily_rva::kPgSpeciesHandleOff);
                const int32_t  slave_cnt = lookup_colony_species_slave_count(colony, sp_h);
                const uint8_t  ref_bit   = (fn_slaver(pg, slave_cnt) != 0u) ? 1u : 0u;
                if (ref_bit != slaver_bit) {
                    g_s8c.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                    if (g_s8c.verify_logs.fetch_add(1u, std::memory_order_relaxed) < 16u) {
                        s8c_logf("[stellaris_mt][S8C2][VERIFY-FAIL] Slaver skip mismatch on pg=%p (fast=%u ref=%u)",
                                 pop_group, static_cast<unsigned>(slaver_bit), static_cast<unsigned>(ref_bit));
                    }
                    uint16_t healed = static_cast<uint16_t>(final_flags & ~0x0004u);
                    if (ref_bit != 0u) healed = static_cast<uint16_t>(healed | 0x0004u);
                    *reinterpret_cast<uint16_t*>(pg + pop_daily_rva::kPgFlagsOff) = healed;
                }
            }
        }
    }
}

} // namespace

// ============================================================================
// Public Verification Table, Telemetry & Hermetic Test Harness API
// ============================================================================
size_t get_s8c_pop_daily_verify_table(const S8cPopDailyVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kS8cVerifyTable;
    }
    return sizeof(kS8cVerifyTable) / sizeof(kS8cVerifyTable[0]);
}

S8cPopDailyStatsSnapshot get_s8c_pop_daily_stats() noexcept {
    S8cPopDailyStatsSnapshot s{};
    s.enabled       = g_s8c.enabled;
    s.installed     = g_s8c.installed;
    s.fast_teb_tls  = g_s8c.fast_teb_tls;
    s.hooks_ok      = g_s8c.hooks_ok;
    s.hooks_failed  = g_s8c.hooks_failed;
    s.verify_limit  = g_s8c.verify_limit;

    const uint32_t cnt   = g_tls_slot_count.load(std::memory_order_acquire);
    const size_t   limit = (cnt < kMaxS8cThreads) ? static_cast<size_t>(cnt) : kMaxS8cThreads;
    for (size_t i = 0; i < limit; ++i) {
        const S8cThreadSlot& t = g_tls_slots[i];
        s.serial_calls                    += t.serial_calls;
        s.serial_invalid_colony_skips     += t.serial_invalid_colony_skips;
        s.serial_nonworking_empty_skips   += t.serial_nonworking_empty_skips;
        s.serial_nonworking_clears        += t.serial_nonworking_clears;
        s.serial_steady_fast_skips        += t.serial_steady_fast_skips;
        s.serial_bit7_fast_commits        += t.serial_bit7_fast_commits;
        s.serial_partial_table_resyncs    += t.serial_partial_table_resyncs;
        s.serial_owner_country_elided     += t.serial_owner_country_elided;
        s.serial_vt250_elided             += t.serial_vt250_elided;
        s.serial_rare_dirty_fallbacks     += t.serial_rare_dirty_fallbacks;

        s.prepass2_calls                  += t.prepass2_calls;
        s.prepass2_rank_slaver_skips      += t.prepass2_rank_slaver_skips;
        s.prepass2_cached_noslaver_skips  += t.prepass2_cached_noslaver_skips;
        s.prepass2_active_slaver_evals    += t.prepass2_active_slaver_evals;
        s.prepass2_empty_hash_skips       += t.prepass2_empty_hash_skips;
        s.prepass2_empty_timed_mod_skips  += t.prepass2_empty_timed_mod_skips;
        s.prepass2_rfo_writes_avoided     += t.prepass2_rfo_writes_avoided;
    }

    s.verify_checks     = g_s8c.verify_checks.load(std::memory_order_relaxed);
    s.verify_mismatches = g_s8c.verify_mismatches.load(std::memory_order_relaxed);
    return s;
}

void reset_s8c_pop_daily_state_for_test() noexcept {
    g_cache_reset_epoch.fetch_add(1u, std::memory_order_relaxed);
    for (size_t i = 0; i < kMaxS8cThreads; ++i) {
        g_tls_slots[i].serial_calls                   = 0;
        g_tls_slots[i].serial_invalid_colony_skips    = 0;
        g_tls_slots[i].serial_nonworking_empty_skips  = 0;
        g_tls_slots[i].serial_nonworking_clears       = 0;
        g_tls_slots[i].serial_steady_fast_skips       = 0;
        g_tls_slots[i].serial_bit7_fast_commits       = 0;
        g_tls_slots[i].serial_partial_table_resyncs   = 0;
        g_tls_slots[i].serial_owner_country_elided    = 0;
        g_tls_slots[i].serial_vt250_elided            = 0;
        g_tls_slots[i].serial_rare_dirty_fallbacks    = 0;

        g_tls_slots[i].prepass2_calls                 = 0;
        g_tls_slots[i].prepass2_rank_slaver_skips     = 0;
        g_tls_slots[i].prepass2_cached_noslaver_skips = 0;
        g_tls_slots[i].prepass2_active_slaver_evals   = 0;
        g_tls_slots[i].prepass2_empty_hash_skips      = 0;
        g_tls_slots[i].prepass2_empty_timed_mod_skips = 0;
        g_tls_slots[i].prepass2_rfo_writes_avoided    = 0;
    }
    g_s8c.verify_checks.store(0u, std::memory_order_relaxed);
    g_s8c.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s8c.verify_logs.store(0u, std::memory_order_relaxed);
}

void configure_s8c_pop_daily_test_env(const S8cPopDailyTestEnv* env) noexcept {
    ensure_s8c_tls_allocated();
    reset_s8c_pop_daily_state_for_test();

    if (!env) {
        g_s8c.test_mode    = false;
        g_s8c.enabled      = false;
        g_s8c.installed    = false;
        g_s8c.verify_limit = 0u;
        g_s8c.test_env     = {};
        return;
    }

    g_s8c.test_mode                  = true;
    g_s8c.enabled                    = true;
    g_s8c.installed                  = true;
    g_s8c.hooks_ok                   = (env->enable_serial ? 1u : 0u) + (env->enable_prepass2 ? 1u : 0u);
    g_s8c.hooks_failed               = 0u;
    g_s8c.enable_serial              = env->enable_serial;
    g_s8c.enable_prepass2            = env->enable_prepass2;
    g_s8c.verify_limit               = env->verify_limit;
    g_s8c.test_env                   = *env;

    g_s8c.va_vt_ret_true             = env->va_vt_ret_true;
    g_s8c.va_vt_ret_false            = env->va_vt_ret_false;
    g_s8c.va_vt_scratch250_get_arr   = env->va_vt_scratch250_get_arr;
    g_s8c.va_vt_jobtype_is_valid     = env->va_vt_jobtype_is_valid;
    g_s8c.va_vt_proptable_get_keys   = env->va_vt_proptable_get_keys;
    g_s8c.va_vt_table1f0_key_valid   = env->va_vt_table1f0_key_valid;
    g_s8c.va_vt_table2b0_key_valid   = env->va_vt_table2b0_key_valid;
}

void test_invoke_pop_group_daily_serial(void* pop_group, void* scratch) noexcept {
    hk_pop_group_daily_serial(pop_group, scratch);
}

void test_invoke_pop_group_daily_prepass2(void* pop_group, void* scratch) noexcept {
    hk_pop_group_daily_prepass2(pop_group, scratch);
}

// ============================================================================
// Stage 8C Module Lifecycle Entry Points (namespace mts::s8)
// ============================================================================
OptModuleResult init_s8c_pop_daily(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s8c_pop_daily";

    const bool master    = mts_env_bool(L"MTS_OPT_S8_DAILY", false);
    const bool sub_alias = mts_env_bool(L"MTS_OPT_S8C_POP_DAILY", master);
    const bool slice_on  = mts_env_bool(L"MTS_OPT_S8_DAILY_POP", sub_alias);
    if (!slice_on) {
        g_s8c.enabled   = false;
        g_s8c.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S8_DAILY=0)");
        return res;
    }

    if (ctx.exe_base == 0) {
        g_s8c.enabled   = false;
        g_s8c.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "skipped (exe_base == 0)");
        return res;
    }

    ensure_s8c_tls_allocated();
    reset_s8c_pop_daily_state_for_test();

    const uintptr_t base    = ctx.exe_base;
    g_s8c.test_mode         = false;
    g_s8c.enabled           = true;
    g_s8c.installed         = false;
    g_s8c.exe_base          = base;
    g_s8c.log_fn            = ctx.log_fn;
    g_s8c.hooks_ok          = 0u;
    g_s8c.hooks_failed      = 0u;
    g_s8c.enable_serial     = mts_env_bool(L"MTS_OPT_S8C_SERIAL", true);
    g_s8c.enable_prepass2   = mts_env_bool(L"MTS_OPT_S8C_PREPASS2", true);

    wchar_t vbuf[64] = {};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_S8_DAILY_VERIFY", vbuf, _countof(vbuf));
    g_s8c.verify_limit = (vlen > 0 && vlen < _countof(vbuf)) ? parse_verify_limit_str(vbuf) : 0u;

    // Bind known vtable target method VAs for guarded devirtualization
    g_s8c.va_vt_ret_true           = base + pop_daily_rva::kVtRetTrue;
    g_s8c.va_vt_ret_false          = base + pop_daily_rva::kVtRetFalse;
    g_s8c.va_vt_scratch250_get_arr = base + pop_daily_rva::kVtScratch250GetArr;
    g_s8c.va_vt_jobtype_is_valid   = base + pop_daily_rva::kVtJobTypeIsValid;
    g_s8c.va_vt_proptable_get_keys = base + pop_daily_rva::kVtPropTableGetKeys;
    g_s8c.va_vt_table1f0_key_valid = base + pop_daily_rva::kVtTable1f0IsJobHandleValid;
    g_s8c.va_vt_table2b0_key_valid = base + pop_daily_rva::kVtTable2b0IsJobKey16Valid;

    // Bind audited engine helper functions
    g_s8c.fn_clear_nonworking_jobs = reinterpret_cast<ClearNonWorkingJobsFn>(base + pop_daily_rva::kClearNonWorkingPopJobs);
    g_s8c.fn_sync_job_counts_1f0   = reinterpret_cast<SyncJobCounts1f0Fn>(base + pop_daily_rva::kSyncPopJobCounts1f0);
    g_s8c.fn_sync_job_cat_2b0      = reinterpret_cast<SyncJobCatCounts2b0Fn>(base + pop_daily_rva::kSyncPopJobCatCounts2b0);
    g_s8c.fn_copy_job_cat_table    = reinterpret_cast<CopyTableFn>(base + pop_daily_rva::kCopyJobCatTable);
    g_s8c.fn_copy_hash_390         = reinterpret_cast<CopyTableFn>(base + pop_daily_rva::kCopyPopModHash390);
    g_s8c.fn_modnode_prop_dirty    = reinterpret_cast<ModNodePropDirtyFn>(base + pop_daily_rva::kModNodePropagateDirty);
    g_s8c.fn_modmgr_enqueue_dirty  = reinterpret_cast<ModMgrEnqueueDirtyFn>(base + pop_daily_rva::kModNodeMgrEnqueueDirty);
    g_s8c.fn_mod_value_lookup      = reinterpret_cast<ModValueLookupFn>(base + pop_daily_rva::kModifierValueLookup);
    g_s8c.fn_tick_timed_mods       = reinterpret_cast<TickTimedModsFn>(base + pop_daily_rva::kTickPopTimedModifiers420);
    g_s8c.fn_calc_slaver_guilds    = reinterpret_cast<CalcSlaverGuildsFn>(base + pop_daily_rva::kCalcSlaverGuildsEnslaved);
    g_s8c.fn_planet_get_coord      = reinterpret_cast<PlanetGetCoordObjFn>(base + pop_daily_rva::kPlanetGetCoordObj);

    const HookTxMark tx = mts_hook_tx_begin();

    if (g_s8c.enable_serial) {
        if (mts_install_detour(
                "S8C1_PopGroupDailySerial",
                base + pop_daily_rva::kPopGroupDailySerial,
                reinterpret_cast<void*>(&hk_pop_group_daily_serial),
                reinterpret_cast<void**>(&g_s8c.orig_daily_serial),
                kSigPopGroupDailySerial,
                sizeof(kSigPopGroupDailySerial)))
        {
            ++g_s8c.hooks_ok;
        } else {
            ++g_s8c.hooks_failed;
        }
    }

    if (g_s8c.enable_prepass2) {
        if (mts_install_detour(
                "S8C2_PopGroupDailyPrePass2",
                base + pop_daily_rva::kPopGroupDailyPrePass2,
                reinterpret_cast<void*>(&hk_pop_group_daily_prepass2),
                reinterpret_cast<void**>(&g_s8c.orig_daily_prepass2),
                kSigPopGroupDailyPrePass2,
                sizeof(kSigPopGroupDailyPrePass2)))
        {
            ++g_s8c.hooks_ok;
        } else {
            ++g_s8c.hooks_failed;
        }
    }

    if (g_s8c.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s8c.orig_daily_serial   = nullptr;
        g_s8c.orig_daily_prepass2 = nullptr;
        g_s8c.enable_serial       = false;
        g_s8c.enable_prepass2     = false;
        g_s8c.hooks_ok            = 0u;
    }

    g_s8c.installed  = (g_s8c.hooks_ok > 0u && g_s8c.hooks_failed == 0u);
    res.enabled      = true;
    res.installed    = g_s8c.installed;
    res.hooks_ok     = g_s8c.hooks_ok;
    res.hooks_failed = g_s8c.hooks_failed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "serial=%d prepass2=%d fast_tls=%d verify=%llu (%u ok, %u failed)",
        g_s8c.enable_serial ? 1 : 0,
        g_s8c.enable_prepass2 ? 1 : 0,
        g_s8c.fast_teb_tls ? 1 : 0,
        static_cast<unsigned long long>(g_s8c.verify_limit),
        g_s8c.hooks_ok,
        g_s8c.hooks_failed);
    return res;
}

void shutdown_s8c_pop_daily(bool process_terminating) {
    if (!g_s8c.enabled && !g_s8c.test_mode) return;
    if (!process_terminating) {
        g_cache_reset_epoch.fetch_add(1u, std::memory_order_relaxed);
    }
    g_s8c.installed = false;
    g_s8c.enabled   = false;
    g_s8c.test_mode = false;
}

void append_s8c_pop_daily_json(char* buf, size_t buf_cap, size_t* pos) {
    const S8cPopDailyStatsSnapshot s = get_s8c_pop_daily_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    mts_json_appendf(
        buf,
        buf_cap,
        pos,
        "{\"enabled\": true, \"installed\": %s, \"fast_teb_tls\": %s, "
        "\"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"serial_calls\": %llu, \"serial_invalid_colony_skips\": %llu, "
        "\"serial_nonworking_empty_skips\": %llu, \"serial_nonworking_clears\": %llu, "
        "\"serial_steady_fast_skips\": %llu, \"serial_bit7_fast_commits\": %llu, "
        "\"serial_partial_table_resyncs\": %llu, \"serial_owner_country_elided\": %llu, "
        "\"serial_vt250_elided\": %llu, \"serial_rare_dirty_fallbacks\": %llu, "
        "\"prepass2_calls\": %llu, \"prepass2_rank_slaver_skips\": %llu, "
        "\"prepass2_cached_noslaver_skips\": %llu, \"prepass2_active_slaver_evals\": %llu, "
        "\"prepass2_empty_hash_skips\": %llu, \"prepass2_empty_timed_mod_skips\": %llu, "
        "\"prepass2_rfo_writes_avoided\": %llu, "
        "\"verify_limit\": %llu, \"verify_checks\": %llu, \"verify_mismatches\": %llu}",
        s.installed ? "true" : "false",
        s.fast_teb_tls ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        static_cast<unsigned long long>(s.serial_calls),
        static_cast<unsigned long long>(s.serial_invalid_colony_skips),
        static_cast<unsigned long long>(s.serial_nonworking_empty_skips),
        static_cast<unsigned long long>(s.serial_nonworking_clears),
        static_cast<unsigned long long>(s.serial_steady_fast_skips),
        static_cast<unsigned long long>(s.serial_bit7_fast_commits),
        static_cast<unsigned long long>(s.serial_partial_table_resyncs),
        static_cast<unsigned long long>(s.serial_owner_country_elided),
        static_cast<unsigned long long>(s.serial_vt250_elided),
        static_cast<unsigned long long>(s.serial_rare_dirty_fallbacks),
        static_cast<unsigned long long>(s.prepass2_calls),
        static_cast<unsigned long long>(s.prepass2_rank_slaver_skips),
        static_cast<unsigned long long>(s.prepass2_cached_noslaver_skips),
        static_cast<unsigned long long>(s.prepass2_active_slaver_evals),
        static_cast<unsigned long long>(s.prepass2_empty_hash_skips),
        static_cast<unsigned long long>(s.prepass2_empty_timed_mod_skips),
        static_cast<unsigned long long>(s.prepass2_rfo_writes_avoided),
        static_cast<unsigned long long>(s.verify_limit),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace s8
} // namespace mts
