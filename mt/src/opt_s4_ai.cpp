#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s4_ai.h"

#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace mts {

namespace {

// ============================================================================
// Audited Hook & Patch Verification Table (13 clean sites, 0 collisions)
// ============================================================================
// Verified against D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe
// Corona Borealis v4.6.2 (9281), ImageBase 0x140000000.
constexpr uint8_t kSigWorkerPopOrWait[12]        = { 0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89 };
constexpr uint8_t kSigAiFindSafePath[12]         = { 0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89 };
constexpr uint8_t kSigBypassCanCountryUse[12]    = { 0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x48,0x89 };
constexpr uint8_t kSigFleetFindPathStd[12]       = { 0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89 };
constexpr uint8_t kSigFleetFindPathAlt[12]       = { 0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89 };
constexpr uint8_t kSigAiFleetStableSort[12]      = { 0x40,0x55,0x57,0x41,0x56,0x41,0x57,0x48,0x83,0xec,0x48,0x4d };
constexpr uint8_t kSigAiFleetInsertSort[12]      = { 0x40,0x53,0x41,0x54,0x41,0x57,0x48,0x83,0xec,0x20,0x49,0x8b };
constexpr uint8_t kSigPlanetGetAvailJobSlots[12] = { 0x40,0x55,0x56,0x41,0x57,0x48,0x83,0xec,0x30,0x49,0x8b,0x00 };
constexpr uint8_t kSigNPlanetJobsAvailPass[12]   = { 0x48,0x89,0x4c,0x24,0x08,0x53,0x55,0x56,0x57,0x41,0x54,0x41 };

// S4A5c: 29-byte zero-skip code patch inside CEconomicUnit::SumCountry @ 0x017d25c0..0x017d25dc
// Vanilla (29B):
//   0x017d25c0: mov rcx, [r10+rsi+8]; lea r8, [rcx+r9*8]; mov rcx, [rbx+rdi]; mov rdx, [rcx];
//               mov rcx, [rdx+rax*8]; lock xadd [r8], rcx; lea r9d, [r9+1]
// Patched (29B):
//   0x017d25c0: mov rdx, [rbx+rdi]; mov rdx, [rdx]; mov rcx, [rdx+rax*8]; test rcx, rcx;
//               je 0x017d25dd; mov r8, [r10+rsi+8]; lock add [r8+rax*8], rcx; nop dword [rax]
// Leaves 0x017d25dd..0x017d25e4 (inc rax; cmp rax, r11; jl 0x017d25c0) untouched!
constexpr uint8_t kSigSumCountryLoopPatch[29] = {
    0x49,0x8b,0x4c,0x32,0x08,
    0x4e,0x8d,0x04,0xc9,
    0x48,0x8b,0x0c,0x3b,
    0x48,0x8b,0x11,
    0x48,0x8b,0x0c,0xc2,
    0xf0,0x49,0x0f,0xc1,0x08,
    0x45,0x8d,0x49,0x01
};
constexpr uint8_t kPatchSumCountryZeroSkip[29] = {
    0x48,0x8b,0x14,0x3b,
    0x48,0x8b,0x12,
    0x48,0x8b,0x0c,0xc2,
    0x48,0x85,0xc9,
    0x74,0x0d,
    0x4d,0x8b,0x44,0x32,0x08,
    0xf0,0x49,0x01,0x0c,0xc0,
    0x0f,0x1f,0x00
};

constexpr uint8_t kSigTriggerEvaluate[12]        = { 0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x20,0x56,0x57 };
constexpr uint8_t kSigAndTriggerEvalImpl[12]     = { 0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x48,0x89 };
constexpr uint8_t kSigOrTriggerEvalImpl[12]      = { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89 };

constexpr S4AiVerifyEntry kS4AiVerifyTable[] = {
    { "S4A1_WorkerPopOrWait",        s4_ai_rva::kWorkerPopOrWait,        kSigWorkerPopOrWait,        sizeof(kSigWorkerPopOrWait),        false },
    { "S4A2a_AiFindSafePath",        s4_ai_rva::kAiFindSafePath,         kSigAiFindSafePath,         sizeof(kSigAiFindSafePath),         false },
    { "S4A2b_BypassCanCountryUse",   s4_ai_rva::kBypassCanCountryUse,    kSigBypassCanCountryUse,    sizeof(kSigBypassCanCountryUse),    false },
    { "S4A3a_FleetFindPathStd",      s4_ai_rva::kFleetFindPathStd,       kSigFleetFindPathStd,       sizeof(kSigFleetFindPathStd),       false },
    { "S4A3b_FleetFindPathAlt",      s4_ai_rva::kFleetFindPathAlt,       kSigFleetFindPathAlt,       sizeof(kSigFleetFindPathAlt),       false },
    { "S4A4a_AiFleetStableSort",     s4_ai_rva::kAiFleetStableSort,      kSigAiFleetStableSort,      sizeof(kSigAiFleetStableSort),      false },
    { "S4A4b_AiFleetInsertSort",     s4_ai_rva::kAiFleetInsertSort,      kSigAiFleetInsertSort,      sizeof(kSigAiFleetInsertSort),      false },
    { "S4A5a_PlanetGetAvailJobSlots",s4_ai_rva::kPlanetGetAvailJobSlots, kSigPlanetGetAvailJobSlots, sizeof(kSigPlanetGetAvailJobSlots), false },
    { "S4A5b_NPlanetJobsAvailPass",  s4_ai_rva::kNPlanetJobsAvailPass,   kSigNPlanetJobsAvailPass,   sizeof(kSigNPlanetJobsAvailPass),   false },
    { "S4A5c_SumCountryZeroSkip",    s4_ai_rva::kSumCountryLoopPatch,    kSigSumCountryLoopPatch,    sizeof(kSigSumCountryLoopPatch),    true  },
    { "S4A6a_TriggerEvaluate",       s4_ai_rva::kTriggerEvaluate,        kSigTriggerEvaluate,        sizeof(kSigTriggerEvaluate),        false },
    { "S4A6b_AndTriggerEvalImpl",    s4_ai_rva::kAndTriggerEvalImpl,     kSigAndTriggerEvalImpl,     sizeof(kSigAndTriggerEvalImpl),     false },
    { "S4A6c_OrTriggerEvalImpl",     s4_ai_rva::kOrTriggerEvalImpl,      kSigOrTriggerEvalImpl,      sizeof(kSigOrTriggerEvalImpl),      false },
};

// ============================================================================
// Game Function Typedefs (Windows x64 __fastcall)
// ============================================================================
using WorkerPopOrWaitFn    = uint8_t  (__fastcall*)(uint8_t* worker, void** out_task);
using RingPopFn            = uint8_t  (__fastcall*)(void* ring, void** out_task);
using WakeWorkersFn        = void     (__fastcall*)(void* sq, uint32_t mode);
using SleepSlotWaitFn      = void     (__fastcall*)(void* sleep_slot);
using TimerSampleFn        = void     (__fastcall*)(int64_t* out_ticks);
using TimerAccumFn         = void     (__fastcall*)(void* timer_obj);

using AiFindSafePathFn     = int64_t* (__fastcall*)(int64_t* out_cost, void* src_sys, void* dst_sys, void* out_path, const void* ctx);
using BypassCanUseFn       = uint8_t  (__fastcall*)(const void* bypass, const void* country);
using CountryCanEnterSysFn = uint8_t  (__fastcall*)(const void* country, const void* sys);
using AiSafePassPredFn     = int32_t  (__fastcall*)(const void* sys, const void* ctx);
using AiSafeEdgeCostFn     = int64_t* (__fastcall*)(int64_t* out_cost, const void* sys_u, const void* sys_v, int32_t edge_idx, const void* ctx);
using PdxPtrArrInsertFn    = void     (__fastcall*)(void* arr, int32_t idx, void** val_ptr);

using FleetFindPathFn      = int64_t* (__fastcall*)(int64_t* out_cost, void* src_sys, void* dst_sys, void* out_list, const void* ctx, const void* extra);
using FleetHyperAllowFn    = uint8_t  (__fastcall*)(const void* sys_u, const void* sys_v, const void* ctx);
using FleetPassPredFn      = int32_t  (__fastcall*)(const void* sys_v, const void* ctx, const void* extra);
using FleetEdgeCostFn      = int64_t* (__fastcall*)(int64_t* out_cost, const void* sys_u, const void* sys_v, int32_t edge_idx, const void* ctx);
using FleetPathEmitListFn  = int64_t* (__fastcall*)(const S4AiPathNode32* dst_node, void* unused_rdx, void* out_list);
using CountryHazardCheckFn = uint8_t  (__fastcall*)(const void* country, const void* sys_v, int32_t cloak_field);

using AiFleetStableSortFn  = void     (__fastcall*)(void** first, void** last, int64_t count, void** buf, int64_t buf_cap, const void* cmp);
using AiFleetInsertSortFn  = void**   (__fastcall*)(void** first, void** last, const void* cmp);
using CalcSystemDistFn     = int64_t* (__fastcall*)(int64_t* out_dist, const void* country, const void* sys_a, const void* sys_b);

using PlanetAvailJobsFn    = int64_t* (__fastcall*)(void* planet, int64_t* out_val, void* job);
using NPlanetJobsAvailFn   = void     (__fastcall*)(void* ctx);

using TriggerEvalFn        = uint8_t  (__fastcall*)(void* trig, void* scope);

// ============================================================================
// Constants & Limits
// ============================================================================
constexpr size_t   kTebTlsSlotsOffset   = 0x1480u;
constexpr uint32_t kMaxS4AiThreads      = 256u;
constexpr int32_t  kMaxPathNodes        = 16384;
constexpr uint32_t kBypassCacheCap      = 8192u;
constexpr uint32_t kTrigTableSize       = 4096u;
constexpr uint32_t kTrigTableMask       = kTrigTableSize - 1u;
constexpr int32_t  kMaxTrigStackDepth   = 64;

enum : uint8_t {
    kTrigKindEmpty    = 0u,
    kTrigKindAnd      = 1u,
    kTrigKindOr       = 2u,
    kTrigKindScripted = 3u,
    kTrigKindLeaf     = 4u,
};

// Immutable read-only trigger vtable cache entry (built once at init, 0 writes at runtime!)
struct alignas(32) TrigVtableEntry {
    uintptr_t     vtable   = 0;
    uint64_t      mask     = 0;
    TriggerEvalFn eval_fn  = nullptr;
    uint8_t       kind     = kTrigKindEmpty;
    uint8_t       pad[7]   = {};
};
static_assert(sizeof(TrigVtableEntry) == 32, "TrigVtableEntry must be 32 bytes");

// ============================================================================
// Zero-Contention Per-Thread Sharded State & Telemetry (ZERO hot LOCK XADD!)
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)

struct alignas(128) S4AiThreadStats {
    uint64_t sentinel_calls          = 0;
    uint64_t sentinel_fast_pops      = 0;
    uint64_t sentinel_spin_waits     = 0;
    uint64_t sentinel_spin_catches   = 0;
    uint64_t sentinel_sleeps         = 0;

    uint64_t safepath_calls          = 0;
    uint64_t safepath_cache_hits     = 0;
    uint64_t safepath_resumed        = 0;
    uint64_t safepath_fresh          = 0;
    uint64_t safepath_fallbacks      = 0;
    uint64_t bypass_canuse_calls     = 0;
    uint64_t bypass_canuse_hits      = 0;

    uint64_t fleetpath_calls         = 0;
    uint64_t fleetpath_cache_hits    = 0;
    uint64_t fleetpath_resumed       = 0;
    uint64_t fleetpath_fresh         = 0;
    uint64_t fleetpath_fallbacks     = 0;

    uint64_t fleetsort_calls         = 0;
    uint64_t fleetsort_items         = 0;
    uint64_t fleetsort_dist_evals    = 0;
    uint64_t fleetsort_dist_deduped  = 0;

    uint64_t jobslots_calls          = 0;
    uint64_t jobslots_hash_hits      = 0;
    uint64_t jobslots_hash_builds    = 0;
    uint64_t jobslots_scan_fast      = 0;
    uint64_t jobslots_invalid        = 0;
    uint64_t avail_passes            = 0;

    uint64_t trig_eval_calls         = 0;
    uint64_t trig_and_calls          = 0;
    uint64_t trig_or_calls           = 0;
    uint64_t trig_nodes_fast         = 0;
    uint64_t trig_table_misses       = 0;
    uint64_t trig_scope_fallbacks    = 0;

    uint64_t verify_checks           = 0;
    uint64_t verify_mismatches       = 0;
};

struct S4AiBypassCache {
    uint64_t    ai_epoch = 0;
    const void* country  = nullptr;
    uint32_t    gen      = 0;
    uint32_t    slot_gen[kBypassCacheCap];
    uint8_t     slot_val[kBypassCacheCap]; // 0 = false, 1 = true
};

// Lazily allocated (~1.1 MB) ONLY on threads that actually call S4A2 (0x00cbd3f0)
struct S4AiSafePathScratch {
    S4AiPathNode32 nodes[kMaxPathNodes];
    S4AiHeapEntry  heap_buf[kMaxPathNodes];
    uint32_t       node_gen[kMaxPathNodes];
    int16_t        heap_pos[kMaxPathNodes];
    uint8_t        state[kMaxPathNodes];     // 0=unvisited, 1=open, 2=settled, 3=impassable

    uint32_t       pass_gen[kMaxPathNodes];
    uint8_t        pass_val[kMaxPathNodes];  // 0=passable, 2=impassable
    uint32_t       enter_gen[kMaxPathNodes];
    uint8_t        enter_val[kMaxPathNodes]; // 0=no, 1=yes
    uint32_t       cost_gen[kMaxPathNodes];
    int64_t        cost_val[kMaxPathNodes];

    uint32_t       cur_node_gen    = 0;
    uint32_t       cur_pass_gen    = 0;
    uint32_t       cur_enter_gen   = 0;
    uint32_t       cur_cost_gen    = 0;

    // Passability & enter/cost cache keys
    uint64_t       pass_epoch      = 0;
    const void*    pass_country    = nullptr;
    int64_t        pass_power      = 0;
    int32_t        pass_cloak      = 0;

    uint64_t       enter_epoch     = 0;
    const void*    enter_country   = nullptr;

    uint64_t       cost_epoch      = 0;
    const void*    cost_country    = nullptr;

    // Resumable Dijkstra key & heap state
    bool           resumable_valid = false;
    bool           exhausted       = false;
    uint64_t       res_epoch       = 0;
    int32_t        res_num_sys     = 0;
    int32_t        res_src_idx     = -1;
    void*          res_src_sys     = nullptr;
    const void*    res_country     = nullptr;
    int64_t        res_power       = 0;
    int32_t        res_cloak       = 0;
    int32_t        paused_node     = -1;
    int32_t        heap_size       = 0;
};

// Lazily allocated (~960 KB) ONLY on threads that actually call S4A3 (0x00f83cf0 / 0x00f847b0)
struct S4AiFleetPathScratch {
    S4AiPathNode32 nodes[kMaxPathNodes];
    S4AiHeapEntry  heap_buf[kMaxPathNodes];
    uint32_t       node_gen[kMaxPathNodes];
    int16_t        heap_pos[kMaxPathNodes];
    uint8_t        state[kMaxPathNodes];     // 0=unvisited, 1=open, 2=settled, 3=impassable

    uint32_t       pass_gen[kMaxPathNodes];
    uint8_t        pass_val[kMaxPathNodes];  // 0=passable, 2=impassable

    uint32_t       cur_node_gen    = 0;
    uint32_t       cur_pass_gen    = 0;

    // Resumable Dijkstra key & heap state
    bool           resumable_valid = false;
    bool           exhausted       = false;
    uint8_t        res_variant     = 0;      // 0 = 0x00f83cf0, 1 = 0x00f847b0
    uint64_t       res_epoch       = 0;
    int32_t        res_num_sys     = 0;
    int32_t        res_src_idx     = -1;
    void*          res_src_sys     = nullptr;
    uint64_t       res_ctx_words[4] = {};
    const void*    res_extra_ptr   = nullptr;
    uint32_t       res_extra_u32   = 0;
    int32_t        paused_node     = -1;
    int32_t        heap_size       = 0;
};

struct alignas(128) S4AiThreadSlot {
    S4AiThreadStats      stats{};
    uint32_t             verify_counter    = 0;
    uint32_t             trig_verify_depth = 0;
    S4AiPlanetModCache   planet_mod_cache{};
    S4AiBypassCache      bypass_cache{};
    S4AiSafePathScratch* safepath_sc = nullptr;
    S4AiFleetPathScratch* fleetpath_sc = nullptr;
};

#pragma warning(pop)

// ============================================================================
// Global Module State
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct S4AiState {
    uintptr_t             exe_base              = 0;
    MtLogFn               log_fn                = nullptr;

    bool                  enabled               = false;
    bool                  installed             = false;
    bool                  has_avx2              = false;

    bool                  enable_sentinel       = false;
    bool                  enable_safepath       = false;
    bool                  enable_fleetpath      = false;
    bool                  enable_fleetsort      = false;
    bool                  enable_monthly        = false;
    bool                  enable_trigger        = false;
    uint32_t              verify_every          = 0;

    uint32_t              hooks_ok              = 0;
    uint32_t              hooks_failed          = 0;

    // TLS management (Win32 TlsAlloc + fast TEB inline slot read)
    DWORD                 tls_index             = TLS_OUT_OF_INDEXES;
    bool                  use_fast_teb_tls      = false;
    std::atomic<uint32_t> slot_count{0};
    std::atomic<S4AiThreadSlot*> slots[kMaxS4AiThreads]{};
    S4AiThreadStats       overflow_stats{};

    // S4A5b: Active NPlanetJobs_AvailPass window generation
    std::atomic<int32_t>  avail_pass_depth{0};
    std::atomic<uint64_t> avail_pass_gen{0};

    // Rare verify mismatch log limiter (only incremented on mismatch!)
    std::atomic<uint32_t> verify_logs_emitted{0};

    // Original trampolines (populated by mts_install_detour)
    WorkerPopOrWaitFn     orig_worker_pop_or_wait = nullptr;
    AiFindSafePathFn      orig_ai_find_safe_path  = nullptr;
    BypassCanUseFn        orig_bypass_can_use     = nullptr;
    FleetFindPathFn       orig_fleet_path_std     = nullptr;
    FleetFindPathFn       orig_fleet_path_alt     = nullptr;
    AiFleetStableSortFn   orig_fleet_stable_sort  = nullptr;
    AiFleetInsertSortFn   orig_fleet_insert_sort  = nullptr;
    PlanetAvailJobsFn     orig_planet_avail_jobs  = nullptr;
    NPlanetJobsAvailFn    orig_nplanetjobs_avail  = nullptr;
    TriggerEvalFn         orig_trigger_eval       = nullptr;
    TriggerEvalFn         orig_and_trigger_eval   = nullptr;
    TriggerEvalFn         orig_or_trigger_eval    = nullptr;

    // Direct internal game helper pointers
    RingPopFn             fn_priv_ring_pop        = nullptr;
    RingPopFn             fn_shared_ring_pop      = nullptr;
    WakeWorkersFn         fn_wake_workers         = nullptr;
    SleepSlotWaitFn       fn_sleep_slot_wait      = nullptr;
    TimerSampleFn         fn_timer_sample         = nullptr;
    TimerAccumFn          fn_timer_accum          = nullptr;

    CountryCanEnterSysFn  fn_country_can_enter    = nullptr;
    AiSafePassPredFn      fn_ai_safe_pass_pred    = nullptr;
    AiSafeEdgeCostFn      fn_ai_safe_edge_cost    = nullptr;
    PdxPtrArrInsertFn     fn_pdx_ptr_arr_insert   = nullptr;

    FleetHyperAllowFn     fn_fleet_hyper_allow    = nullptr;
    FleetPassPredFn       fn_fleet_pass_std       = nullptr;
    FleetPassPredFn       fn_fleet_pass_alt       = nullptr;
    FleetEdgeCostFn       fn_fleet_edge_cost      = nullptr;
    FleetPathEmitListFn   fn_fleet_emit_list      = nullptr;
    CountryHazardCheckFn  fn_country_hazard_check = nullptr;

    CalcSystemDistFn      fn_calc_sys_dist        = nullptr;

    // S4A6: Immutable read-only trigger vtable hash table (built once at init) + Issue #2 UAF guard
    uintptr_t             text_lo                 = 0;
    uintptr_t             text_hi                 = 0;
    uintptr_t             rdata_lo                = 0;
    uintptr_t             rdata_hi                = 0;
    uintptr_t             va_trigger_eval         = 0;
    uintptr_t             va_trigger_chk_scope    = 0;
    uintptr_t             va_composite_check_sync = 0;
    bool                  enable_uaf_guard        = false;
    uint32_t              check_sync_vt_patched   = 0;
    uintptr_t*            patched_check_sync_slots[256]{};
    std::atomic<uint32_t> uaf_children_sanitized{0};
    uint32_t              trig_vtables_indexed    = 0;
    uint32_t              trig_vtables_and        = 0;
    uint32_t              trig_vtables_or         = 0;
    uint32_t              trig_vtables_scripted   = 0;
    uint32_t              trig_vtables_leaf       = 0;
    TrigVtableEntry       trig_table[kTrigTableSize];
};
#pragma warning(pop)

S4AiState g_s4a{};

void s4a_logf(const char* fmt, ...) {
    if (!g_s4a.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_s4a.log_fn("%s", buf);
}

// ============================================================================
// Fast TEB TLS Helpers (Zero thread_local, Zero hot-path atomics)
// ============================================================================
bool probe_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) return false;
    const DWORD saved_err = GetLastError();
    constexpr uintptr_t kSentinel = 0x5A5A24681357A5A5ULL;
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        SetLastError(saved_err);
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    SetLastError(saved_err);
    return check == kSentinel;
}

inline S4AiThreadSlot* get_thread_slot_fast() noexcept {
    const DWORD idx = g_s4a.tls_index;
    if (idx == TLS_OUT_OF_INDEXES) return nullptr;
    void* raw = nullptr;
    if (g_s4a.use_fast_teb_tls) {
        raw = reinterpret_cast<void*>(__readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u)));
    } else {
        const DWORD saved_err = GetLastError();
        raw = TlsGetValue(idx);
        SetLastError(saved_err);
    }
    if (raw != nullptr) {
        return static_cast<S4AiThreadSlot*>(raw);
    }

    // Slow path: once per thread lifetime
    const DWORD saved_err = GetLastError();
    const uint32_t slot_id = g_s4a.slot_count.fetch_add(1u, std::memory_order_relaxed);
    if (slot_id >= kMaxS4AiThreads) {
        g_s4a.slot_count.fetch_sub(1u, std::memory_order_relaxed);
        SetLastError(saved_err);
        return nullptr;
    }
    void* mem = VirtualAlloc(nullptr, sizeof(S4AiThreadSlot), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        SetLastError(saved_err);
        return nullptr;
    }
    auto* slot = static_cast<S4AiThreadSlot*>(mem);
    // VirtualAlloc zero-initializes all fields; set planet_mod_cache keys to kEmptyKey on first build
    g_s4a.slots[slot_id].store(slot, std::memory_order_release);
    TlsSetValue(idx, slot);
    SetLastError(saved_err);
    return slot;
}

inline S4AiThreadStats* get_thread_stats(S4AiThreadSlot** out_slot = nullptr) noexcept {
    S4AiThreadSlot* s = get_thread_slot_fast();
    if (out_slot) *out_slot = s;
    return s ? &s->stats : &g_s4a.overflow_stats;
}

inline S4AiSafePathScratch* ensure_safepath_scratch(S4AiThreadSlot* slot) noexcept {
    if (!slot) return nullptr;
    if (slot->safepath_sc) return slot->safepath_sc;
    const DWORD saved_err = GetLastError();
    void* mem = VirtualAlloc(nullptr, sizeof(S4AiSafePathScratch), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    SetLastError(saved_err);
    slot->safepath_sc = static_cast<S4AiSafePathScratch*>(mem);
    return slot->safepath_sc;
}

inline S4AiFleetPathScratch* ensure_fleetpath_scratch(S4AiThreadSlot* slot) noexcept {
    if (!slot) return nullptr;
    if (slot->fleetpath_sc) return slot->fleetpath_sc;
    const DWORD saved_err = GetLastError();
    void* mem = VirtualAlloc(nullptr, sizeof(S4AiFleetPathScratch), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    SetLastError(saved_err);
    slot->fleetpath_sc = static_cast<S4AiFleetPathScratch*>(mem);
    return slot->fleetpath_sc;
}

inline bool should_verify_sample(S4AiThreadSlot* slot) noexcept {
    const uint32_t every = g_s4a.verify_every;
    if (every == 0u) return false;
    if (every == 1u) return true;
    if (!slot) return false;
    return ((++slot->verify_counter) % every) == 0u;
}

// ============================================================================
// Game Global & Pool Helpers
// ============================================================================
inline const uint8_t* read_global_ptr(uint32_t rva) noexcept {
    return *reinterpret_cast<const uint8_t* const*>(g_s4a.exe_base + rva);
}

template <size_t kHandleOff>
inline const uint8_t* resolve_pool_obj(const uint8_t* pool, const uint8_t* null_obj, uint32_t handle) noexcept {
    if (pool != nullptr) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + s4_ai_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + s4_ai_rva::kPoolSlotsOff);
            const uint8_t* obj   = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
            if (obj != nullptr && *reinterpret_cast<const uint32_t*>(obj + kHandleOff) == handle) {
                return obj;
            }
        }
    }
    return null_obj;
}

// Read-only UpdateAI epoch detection (0 extra hooks, 0 probe collisions!)
inline bool query_in_parallel_ai(uint64_t* out_epoch) noexcept {
    const uint8_t in_ai = *reinterpret_cast<const volatile uint8_t*>(
        g_s4a.exe_base + s4_ai_rva::kInParallelUpdateAiFlag);
    if (in_ai == 0u) return false;
    const void* op_cache = *reinterpret_cast<void* const volatile*>(
        g_s4a.exe_base + s4_ai_rva::kGlobalAiOpinionCache);
    if (op_cache == nullptr) return false;

    const uint32_t ai_gen = *reinterpret_cast<const volatile uint32_t*>(
        g_s4a.exe_base + s4_ai_rva::kAiGenCounter);
    const uint8_t* gs = read_global_ptr(s4_ai_rva::kGameStatePtr);
    const uint32_t date_ticks = gs ? *reinterpret_cast<const volatile uint32_t*>(gs + s4_ai_rva::kGameStateDateTicksOff) : 0u;
    *out_epoch = (static_cast<uint64_t>(date_ticks) << 32) | static_cast<uint64_t>(ai_gen);
    return true;
}

// clamp_mod_val is shared via kernels/s4_ai_kernel.inl

// ============================================================================
// S4A1: Clausewitz WorkerPopOrWait Sentinel Spin-Backoff Fix (0x01d052a0)
// ============================================================================
uint8_t __fastcall detour_worker_pop_or_wait(uint8_t* worker, void** out_task) {
    if (!worker || !out_task) {
        return g_s4a.orig_worker_pop_or_wait(worker, out_task);
    }

    S4AiThreadStats* const ts = get_thread_stats();
    ++ts->sentinel_calls;

    uint8_t* const pool = *reinterpret_cast<uint8_t* const*>(worker + s4_ai_rva::kWorkerPoolPtrOff);
    const int32_t  prio = *reinterpret_cast<const int32_t*>(worker + s4_ai_rva::kWorkerPrioOff);
    const size_t   sq_off = (prio == 2) ? 0x100u : ((prio == 1) ? 0x400u : ((prio == 0) ? 0x700u : 0x400u));
    uint8_t* const sq = pool + sq_off;

    *out_task = nullptr;

    auto* const active_searchers = reinterpret_cast<volatile LONG*>(sq + s4_ai_rva::kSqActiveSearchersOff);
    auto* const pending_groups   = reinterpret_cast<const volatile int32_t*>(sq + s4_ai_rva::kSqPendingGroupsOff);
    auto* const worker_state     = reinterpret_cast<const volatile uint8_t*>(worker + s4_ai_rva::kWorkerStateByteOff);
    uint8_t* const priv_ring     = worker + s4_ai_rva::kWorkerPrivRingOff;
    uint8_t* const shared_cont   = *reinterpret_cast<uint8_t* const*>(sq + s4_ai_rva::kSqSharedContPtrOff);
    uint8_t* const shared_ring   = shared_cont + s4_ai_rva::kSharedContRingOff;

    InterlockedIncrement(active_searchers);

    // Immediate non-blocking pop from private ring then shared ring (identical to vanilla)
    if (g_s4a.fn_priv_ring_pop(priv_ring, out_task) != 0u ||
        g_s4a.fn_shared_ring_pop(shared_ring, out_task) != 0u)
    {
        ++ts->sentinel_fast_pops;
        if (InterlockedExchangeAdd(active_searchers, -1) == 1) {
            g_s4a.fn_wake_workers(sq, 0u);
        }
        return 1u;
    }

    // Shutdown check (exact match to 0x01d05342..0x01d05361)
    if (*worker_state == 2u) {
        g_s4a.fn_wake_workers(sq, 1u);
        InterlockedDecrement(active_searchers);
        return 0u;
    }

    // Sentinel Spin-Backoff Fix (STRICTLY BOUNDED — zero livelock / zero sibling starvation):
    // If we are the sole active searcher (*active_searchers == 1) while another worker is
    // executing (*pending_groups > 0), hold the sentinel token for at most 20 brief adaptive
    // Zen 3 PAUSE rounds (~4-5 us total, ZERO SwitchToThread while holding active_searchers!).
    // This catches >95% of burst tasks in <50 ns with 0 LOCK traffic, and ALWAYS exits cleanly
    // to release [sq+0xc0] so producers can wake peers and WorkerLoop stays 100% livelock-free!
    if (*active_searchers == 1 && *pending_groups > 0) {
        ++ts->sentinel_spin_waits;
        const auto* const priv_w   = reinterpret_cast<const volatile uint32_t*>(priv_ring + s4_ai_rva::kRingWriteIdxOff);
        const auto* const priv_r   = reinterpret_cast<const volatile uint32_t*>(priv_ring + s4_ai_rva::kRingReadIdxOff);
        const auto* const shared_w = reinterpret_cast<const volatile uint32_t*>(shared_ring + s4_ai_rva::kRingWriteIdxOff);
        const auto* const shared_r = reinterpret_cast<const volatile uint32_t*>(shared_ring + s4_ai_rva::kRingReadIdxOff);

        for (uint32_t round = 0u; round < 20u; ++round) {
            if (*active_searchers != 1 || *pending_groups <= 0 || *worker_state == 2u) {
                break;
            }
            if (static_cast<int32_t>(*priv_w - *priv_r) > 0 ||
                static_cast<int32_t>(*shared_w - *shared_r) > 0)
            {
                if (g_s4a.fn_priv_ring_pop(priv_ring, out_task) != 0u ||
                    g_s4a.fn_shared_ring_pop(shared_ring, out_task) != 0u)
                {
                    ++ts->sentinel_spin_catches;
                    if (InterlockedExchangeAdd(active_searchers, -1) == 1) {
                        g_s4a.fn_wake_workers(sq, 0u);
                    }
                    return 1u;
                }
            }

            const uint32_t shift  = (round < 6u) ? round : 6u;
            const uint32_t pauses = 1u << shift;
            for (uint32_t p = 0u; p < pauses; ++p) {
                _mm_pause();
                if ((p & 15u) == 15u) {
                    if (static_cast<int32_t>(*priv_w - *priv_r) > 0 ||
                        static_cast<int32_t>(*shared_w - *shared_r) > 0 ||
                        *active_searchers != 1 || *pending_groups <= 0 || *worker_state == 2u)
                    {
                        break;
                    }
                }
            }
        }

        if (*worker_state == 2u) {
            g_s4a.fn_wake_workers(sq, 1u);
            InterlockedDecrement(active_searchers);
            return 0u;
        }
    }

    // Standard decrement + re-check epilogue (exact match to 0x01d05366..0x01d053ec)
    const LONG prev = InterlockedExchangeAdd(active_searchers, -1);
    if (prev == 1) {
        const uint32_t sr = *reinterpret_cast<const volatile uint32_t*>(shared_ring + s4_ai_rva::kRingReadIdxOff);
        const uint32_t sw = *reinterpret_cast<const volatile uint32_t*>(shared_ring + s4_ai_rva::kRingWriteIdxOff);
        const uint32_t pr = *reinterpret_cast<const volatile uint32_t*>(priv_ring + s4_ai_rva::kRingReadIdxOff);
        const uint32_t pw = *reinterpret_cast<const volatile uint32_t*>(priv_ring + s4_ai_rva::kRingWriteIdxOff);
        if (static_cast<int32_t>(sw - sr) > 0 || static_cast<int32_t>(pw - pr) > 0) {
            return 1u;
        }
        if (*pending_groups > 0) {
            // Yield SMT sibling ONCE AFTER releasing active_searchers so [sq+0xc0]==0 is visible
            // to all producers/WorkerLoop while avoiding a tight LOCK XADD storm during long tasks!
            SwitchToThread();
            return 1u;
        }
    }

    // Park worker on its sleep slot with exact vanilla idle-timer bookkeeping
    ++ts->sentinel_sleeps;
    uint8_t* const sleep_flag_ptr = worker + s4_ai_rva::kWorkerSleepFlagOff;
    const uint8_t  prev_sleep     = *sleep_flag_ptr;
    *sleep_flag_ptr = 1u;

    struct WorkerSleepTimer {
        void*   counter_ptr;
        int64_t start_ticks;
    };
    WorkerSleepTimer timer{};
    timer.counter_ptr = worker + s4_ai_rva::kWorkerTimerCtrOff;
    g_s4a.fn_timer_sample(&timer.start_ticks);

    uint8_t* const sleep_slots = *reinterpret_cast<uint8_t* const*>(sq + s4_ai_rva::kSqSleepSlotsPtrOff);
    const int32_t  worker_idx  = *reinterpret_cast<const int32_t*>(worker + s4_ai_rva::kWorkerIndexOff);
    g_s4a.fn_sleep_slot_wait(sleep_slots + static_cast<size_t>(worker_idx) * s4_ai_rva::kSqSleepSlotStride);
    g_s4a.fn_timer_accum(&timer);
    *sleep_flag_ptr = prev_sleep;
    return 1u;
}

// ============================================================================
// S4A2b: CBypass::CanCountryUse Per-Thread UpdateAI Epoch Cache (0x006f11c0)
// ============================================================================
inline uint8_t bypass_can_use_cached(const void* bp, const void* country, S4AiThreadSlot* slot, bool in_ai, uint64_t ai_epoch) noexcept {
    S4AiThreadStats* const ts = slot ? &slot->stats : &g_s4a.overflow_stats;
    ++ts->bypass_canuse_calls;

    if (in_ai && slot != nullptr && bp != nullptr && country != nullptr) {
        const uint32_t bp_idx = (*reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(bp) + s4_ai_rva::kBypassHandleOff)) & 0x00FFFFFFu;
        if (bp_idx < kBypassCacheCap) {
            S4AiBypassCache& bc = slot->bypass_cache;
            if (bc.ai_epoch != ai_epoch || bc.country != country || bc.gen == 0u) {
                bc.ai_epoch = ai_epoch;
                bc.country  = country;
                if (++bc.gen == 0u) {
                    std::memset(bc.slot_gen, 0, sizeof(bc.slot_gen));
                    bc.gen = 1u;
                }
            }
            if (bc.slot_gen[bp_idx] == bc.gen) {
                ++ts->bypass_canuse_hits;
                const uint8_t cached = bc.slot_val[bp_idx];
                if (should_verify_sample(slot)) {
                    const uint8_t van = g_s4a.orig_bypass_can_use(bp, country);
                    ++ts->verify_checks;
                    if ((cached != 0u) != (van != 0u)) {
                        ++ts->verify_mismatches;
                        if (g_s4a.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                            s4a_logf("OPT_S4_AI VERIFY MISMATCH [S4A2b BypassCanUse]: bp_idx=%u fast=%u van=%u",
                                     bp_idx, cached, van);
                        }
                    }
                }
                return cached;
            }
            const uint8_t val = g_s4a.orig_bypass_can_use(bp, country) != 0u ? 1u : 0u;
            bc.slot_gen[bp_idx] = bc.gen;
            bc.slot_val[bp_idx] = val;
            return val;
        }
    }
    return g_s4a.orig_bypass_can_use(bp, country);
}

uint8_t __fastcall detour_bypass_can_country_use(const void* bp, const void* country) {
    S4AiThreadSlot* slot = nullptr;
    get_thread_stats(&slot);
    uint64_t ai_epoch = 0;
    const bool in_ai = query_in_parallel_ai(&ai_epoch);
    return bypass_can_use_cached(bp, country, slot, in_ai, ai_epoch);
}

// ============================================================================
// S4A2a: Resumable Dijkstra for AiFindSafePath (0x00cbd3f0)
// ============================================================================
inline uint8_t safepath_get_node_state(S4AiSafePathScratch* sc, int32_t v) noexcept {
    return (sc->node_gen[v] == sc->cur_node_gen) ? sc->state[v] : 0u;
}

inline void safepath_relax_edge(
    S4AiSafePathScratch* sc,
    S4AiMinHeap&         heap,
    int32_t              u_idx,
    int32_t              v_idx,
    void*                sys_v,
    int64_t              edge_cost,
    int32_t              is_bypass) noexcept
{
    S4AiPathNode32* const node_u = &sc->nodes[u_idx];
    S4AiPathNode32* const node_v = &sc->nodes[v_idx];
    const int64_t         cand_g = node_u->g_cost + edge_cost;
    const uint32_t        cand_h = node_u->hops + 1u;

    const uint8_t st = safepath_get_node_state(sc, v_idx);
    if (st == 1u) {
        // Already in open set: exact match to 0x00cbda00..0x00cbdae5
        if (cand_g < node_v->g_cost || (cand_g == node_v->g_cost && cand_h < node_v->hops)) {
            node_v->parent    = node_u;
            node_v->g_cost    = cand_g;
            node_v->is_bypass = is_bypass;
            node_v->hops      = cand_h;
            heap.decrease_key(v_idx, cand_g);
        }
    } else if (st == 0u) {
        // First discovery: exact match to 0x00cbdaea..0x00cbdd51
        sc->node_gen[v_idx] = sc->cur_node_gen;
        sc->state[v_idx]    = 1u;
        node_v->sys_ptr     = sys_v;
        node_v->parent      = node_u;
        node_v->g_cost      = cand_g;
        node_v->is_bypass   = is_bypass;
        node_v->hops        = cand_h;
        heap.push(v_idx, cand_g);
    }
}

void safepath_expand_node(
    S4AiSafePathScratch* sc,
    S4AiMinHeap&         heap,
    int32_t              u_idx,
    int32_t              num_sys,
    const uint8_t*       gal_pool,
    const uint8_t*       null_gal,
    const uint8_t*       bp_pool,
    const uint8_t*       null_bp,
    const void*          ctx,
    const void*          country,
    S4AiThreadSlot*      slot,
    bool                 in_ai,
    uint64_t             ai_epoch) noexcept
{
    const auto* const sys_u = static_cast<const uint8_t*>(sc->nodes[u_idx].sys_ptr);
    const int32_t hcnt = *reinterpret_cast<const int32_t*>(sys_u + s4_ai_rva::kGalObjHyperCntOff);
    const uint8_t* const hdata = *reinterpret_cast<const uint8_t* const*>(sys_u + s4_ai_rva::kGalObjHyperDataOff);

    auto eval_pass = [&](int32_t v_idx, const uint8_t* sys_v) noexcept -> uint8_t {
        if (sc->pass_gen[v_idx] == sc->cur_pass_gen) {
            return sc->pass_val[v_idx];
        }
        const int32_t r = g_s4a.fn_ai_safe_pass_pred(sys_v, ctx);
        const uint8_t rv = (r == 2) ? 2u : 0u;
        sc->pass_gen[v_idx] = sc->cur_pass_gen;
        sc->pass_val[v_idx] = rv;
        return rv;
    };

    auto eval_enter = [&](int32_t v_idx, const uint8_t* sys_v) noexcept -> uint8_t {
        if (sc->enter_gen[v_idx] == sc->cur_enter_gen) {
            return sc->enter_val[v_idx];
        }
        const uint8_t r = g_s4a.fn_country_can_enter(country, sys_v) != 0u ? 1u : 0u;
        sc->enter_gen[v_idx] = sc->cur_enter_gen;
        sc->enter_val[v_idx] = r;
        return r;
    };

    auto eval_hcost = [&](int32_t v_idx, const uint8_t* sys_v, int32_t edge_idx) noexcept -> int64_t {
        if (sc->cost_gen[v_idx] == sc->cur_cost_gen) {
            return sc->cost_val[v_idx];
        }
        int64_t c = 0;
        g_s4a.fn_ai_safe_edge_cost(&c, sys_u, sys_v, edge_idx, ctx);
        sc->cost_gen[v_idx] = sc->cur_cost_gen;
        sc->cost_val[v_idx] = c;
        return c;
    };

    // 1. Hyperlane edges (exact order 0..hcnt-1)
    for (int32_t e = 0; e < hcnt; ++e) {
        const uint32_t h = *reinterpret_cast<const uint32_t*>(
            hdata + static_cast<size_t>(e) * s4_ai_rva::kHyperlaneStride + s4_ai_rva::kHyperlaneTargetOff);
        const int16_t v_s16 = static_cast<int16_t>(h & 0xFFFFu);
        if (v_s16 < 0 || static_cast<int32_t>(v_s16) >= num_sys) continue;
        const int32_t v = static_cast<int32_t>(v_s16);
        if (safepath_get_node_state(sc, v) >= 2u) continue;

        const uint8_t* const sys_v = resolve_pool_obj<s4_ai_rva::kGalObjHandleOff>(gal_pool, null_gal, h);
        if (sys_v == sys_u) continue;
        if (eval_enter(v, sys_v) == 0u) continue;

        if (eval_pass(v, sys_v) == 2u) {
            sc->node_gen[v] = sc->cur_node_gen;
            sc->state[v]    = 3u; // permanently impassable for this search
            continue;
        }
        const int64_t cost = eval_hcost(v, sys_v, e);
        safepath_relax_edge(sc, heap, u_idx, v, const_cast<uint8_t*>(sys_v), cost, 0);
    }

    // 2. Bypass edges (direct O(K) enumeration, zero TLS+0x378 writes, zero O(K^2) scans!)
    const int32_t bp_cnt = *reinterpret_cast<const int32_t*>(sys_u + s4_ai_rva::kGalObjBpCntOff);
    if (bp_cnt > 0) {
        const uint32_t* const bp_handles = *reinterpret_cast<const uint32_t* const*>(sys_u + s4_ai_rva::kGalObjBpDataOff);
        for (int32_t bi = 0; bi < bp_cnt; ++bi) {
            const uint8_t* const src_bp = resolve_pool_obj<s4_ai_rva::kBypassHandleOff>(bp_pool, null_bp, bp_handles[bi]);
            if (bypass_can_use_cached(src_bp, country, slot, in_ai, ai_epoch) == 0u) continue;

            const int32_t conn_cnt = *reinterpret_cast<const int32_t*>(src_bp + s4_ai_rva::kBypassConnCntOff);
            if (conn_cnt <= 0) continue;
            const uint32_t* const conn_handles = *reinterpret_cast<const uint32_t* const*>(src_bp + s4_ai_rva::kBypassConnDataOff);
            for (int32_t ci = 0; ci < conn_cnt; ++ci) {
                const uint8_t* const dst_bp = resolve_pool_obj<s4_ai_rva::kBypassHandleOff>(bp_pool, null_bp, conn_handles[ci]);
                if (bypass_can_use_cached(dst_bp, country, slot, in_ai, ai_epoch) == 0u) continue;

                const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + s4_ai_rva::kBypassSystemOff);
                const int16_t v_s16 = static_cast<int16_t>(dst_sys_h & 0xFFFFu);
                if (v_s16 < 0 || static_cast<int32_t>(v_s16) >= num_sys) continue;
                const int32_t v = static_cast<int32_t>(v_s16);
                if (safepath_get_node_state(sc, v) >= 2u) continue;

                const uint8_t* const sys_v = resolve_pool_obj<s4_ai_rva::kGalObjHandleOff>(gal_pool, null_gal, dst_sys_h);
                if (sys_v == sys_u) continue;

                if (eval_pass(v, sys_v) == 2u) {
                    sc->node_gen[v] = sc->cur_node_gen;
                    sc->state[v]    = 3u;
                    continue;
                }
                // Exact match to 0x00cbace2: bypass edge cost is strictly 0 in AiFindSafePath
                safepath_relax_edge(sc, heap, u_idx, v, const_cast<uint8_t*>(sys_v), 0LL, 1);
            }
        }
    }
}

int64_t* __fastcall detour_ai_find_safe_path(
    int64_t*    out_cost,
    void*       src_sys,
    void*       dst_sys,
    void*       out_path,
    const void* ctx)
{
    S4AiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_thread_stats(&slot);
    ++ts->safepath_calls;

    const uint8_t* const gal_pool = read_global_ptr(s4_ai_rva::kGalObjPoolPtr);
    const uint8_t* const null_gal = read_global_ptr(s4_ai_rva::kNullGalObjPtr);
    const uint8_t* const bp_pool  = read_global_ptr(s4_ai_rva::kBypassPoolPtr);
    const uint8_t* const null_bp  = read_global_ptr(s4_ai_rva::kNullBypassPtr);

    if (!out_cost || !src_sys || !dst_sys || !out_path || !ctx || !gal_pool) {
        ++ts->safepath_fallbacks;
        return g_s4a.orig_ai_find_safe_path(out_cost, src_sys, dst_sys, out_path, ctx);
    }

    const int32_t num_sys = *reinterpret_cast<const int32_t*>(gal_pool + s4_ai_rva::kPoolMaxIdOff) + 1;
    if (num_sys <= 0 || num_sys > kMaxPathNodes) {
        ++ts->safepath_fallbacks;
        return g_s4a.orig_ai_find_safe_path(out_cost, src_sys, dst_sys, out_path, ctx);
    }

    const uint32_t src_h   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(src_sys) + s4_ai_rva::kGalObjHandleOff);
    const int32_t  src_idx = static_cast<int32_t>(src_h & 0x00FFFFFFu);
    if (src_idx >= num_sys) {
        *out_cost = s4_ai_rva::kUnreachableCost;
        return out_cost;
    }
    const int16_t src_s16 = static_cast<int16_t>(src_h & 0xFFFFu);
    if (src_s16 < 0 || static_cast<int32_t>(src_s16) != src_idx) {
        ++ts->safepath_fallbacks;
        return g_s4a.orig_ai_find_safe_path(out_cost, src_sys, dst_sys, out_path, ctx);
    }

    S4AiSafePathScratch* const sc = ensure_safepath_scratch(slot);
    if (!sc) {
        ++ts->safepath_fallbacks;
        return g_s4a.orig_ai_find_safe_path(out_cost, src_sys, dst_sys, out_path, ctx);
    }

    const auto* const ctx_b = static_cast<const uint8_t*>(ctx);
    const void* const country = *reinterpret_cast<void* const*>(ctx_b + 0x00);
    const int64_t     power   = *reinterpret_cast<const int64_t*>(ctx_b + 0x08);
    const int32_t     cloak   = *reinterpret_cast<const int32_t*>(ctx_b + 0x10);

    uint64_t ai_epoch = 0;
    const bool in_ai = query_in_parallel_ai(&ai_epoch);

    const uint32_t dst_h   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(dst_sys) + s4_ai_rva::kGalObjHandleOff);
    const int32_t  dst_idx = static_cast<int32_t>(dst_h & 0x00FFFFFFu);
    const bool     dst_idx_valid = (dst_idx >= 0 && dst_idx < num_sys && static_cast<int32_t>(static_cast<int16_t>(dst_h & 0xFFFFu)) == dst_idx);

    // Refresh per-epoch vertex caches (inside UpdateAI) or per-search caches (outside UpdateAI)
    if (!in_ai || sc->pass_epoch != ai_epoch || sc->pass_country != country ||
        sc->pass_power != power || sc->pass_cloak != cloak || sc->cur_pass_gen == 0u)
    {
        sc->pass_epoch   = in_ai ? ai_epoch : 0u;
        sc->pass_country = country;
        sc->pass_power   = power;
        sc->pass_cloak   = cloak;
        if (++sc->cur_pass_gen == 0u) {
            std::memset(sc->pass_gen, 0, sizeof(sc->pass_gen));
            sc->cur_pass_gen = 1u;
        }
    }
    if (!in_ai || sc->enter_epoch != ai_epoch || sc->enter_country != country || sc->cur_enter_gen == 0u) {
        sc->enter_epoch   = in_ai ? ai_epoch : 0u;
        sc->enter_country = country;
        if (++sc->cur_enter_gen == 0u) {
            std::memset(sc->enter_gen, 0, sizeof(sc->enter_gen));
            sc->cur_enter_gen = 1u;
        }
    }
    if (!in_ai || sc->cost_epoch != ai_epoch || sc->cost_country != country || sc->cur_cost_gen == 0u) {
        sc->cost_epoch   = in_ai ? ai_epoch : 0u;
        sc->cost_country = country;
        if (++sc->cur_cost_gen == 0u) {
            std::memset(sc->cost_gen, 0, sizeof(sc->cost_gen));
            sc->cur_cost_gen = 1u;
        }
    }

    const bool can_resume =
        in_ai && sc->resumable_valid &&
        sc->res_epoch   == ai_epoch &&
        sc->res_num_sys == num_sys &&
        sc->res_src_idx == src_idx &&
        sc->res_src_sys == src_sys &&
        sc->res_country == country &&
        sc->res_power   == power &&
        sc->res_cloak   == cloak;

    int32_t found_idx = -1;
    if (can_resume) {
        const uint8_t dst_st = dst_idx_valid ? safepath_get_node_state(sc, dst_idx) : 0u;
        if (dst_st == 2u && sc->nodes[dst_idx].sys_ptr == dst_sys) {
            ++ts->safepath_cache_hits;
            found_idx = dst_idx;
        } else if (dst_st == 3u || sc->exhausted) {
            ++ts->safepath_cache_hits;
            found_idx = -1;
        } else {
            ++ts->safepath_resumed;
            S4AiMinHeap heap{ sc->heap_buf, sc->heap_pos, sc->heap_size, kMaxPathNodes };
            if (sc->paused_node >= 0) {
                const int32_t p = sc->paused_node;
                sc->paused_node = -1;
                safepath_expand_node(sc, heap, p, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                     ctx, country, slot, in_ai, ai_epoch);
            }
            while (heap.size > 0) {
                const int32_t u = heap.pop_min();
                sc->state[u] = 2u;
                if (sc->nodes[u].sys_ptr == dst_sys) {
                    sc->paused_node = u;
                    found_idx       = u;
                    break;
                }
                safepath_expand_node(sc, heap, u, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                     ctx, country, slot, in_ai, ai_epoch);
            }
            sc->heap_size = heap.size;
            if (found_idx < 0) {
                sc->exhausted = true;
            }
        }
    } else {
        ++ts->safepath_fresh;
        if (++sc->cur_node_gen == 0u) {
            std::memset(sc->node_gen, 0, sizeof(sc->node_gen));
            sc->cur_node_gen = 1u;
        }
        sc->resumable_valid = in_ai;
        sc->exhausted       = false;
        sc->res_epoch       = ai_epoch;
        sc->res_num_sys     = num_sys;
        sc->res_src_idx     = src_idx;
        sc->res_src_sys     = src_sys;
        sc->res_country     = country;
        sc->res_power       = power;
        sc->res_cloak       = cloak;
        sc->paused_node     = -1;

        sc->node_gen[src_idx] = sc->cur_node_gen;
        sc->state[src_idx]    = 1u;
        sc->nodes[src_idx]    = { src_sys, nullptr, 0LL, 0, 0u };

        S4AiMinHeap heap{ sc->heap_buf, sc->heap_pos, 0, kMaxPathNodes };
        heap.push(src_idx, 0LL);

        while (heap.size > 0) {
            const int32_t u = heap.pop_min();
            sc->state[u] = 2u;
            if (sc->nodes[u].sys_ptr == dst_sys) {
                sc->paused_node = u;
                found_idx       = u;
                break;
            }
            safepath_expand_node(sc, heap, u, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                 ctx, country, slot, in_ai, ai_epoch);
        }
        sc->heap_size = heap.size;
        if (found_idx < 0) {
            sc->exhausted = true;
        }
    }

    const int64_t fast_cost = (found_idx >= 0) ? sc->nodes[found_idx].g_cost : s4_ai_rva::kUnreachableCost;

    if (should_verify_sample(slot)) {
        std::vector<void*> fast_path;
        if (found_idx >= 0) {
            for (const S4AiPathNode32* cur = &sc->nodes[found_idx]; cur != nullptr; cur = cur->parent) {
                fast_path.push_back(cur->sys_ptr);
            }
        }
        const int32_t orig_sz = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(out_path) + 0x14);
        int64_t van_cost = 0;
        g_s4a.orig_ai_find_safe_path(&van_cost, src_sys, dst_sys, out_path, ctx);
        const int32_t new_sz = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(out_path) + 0x14);
        void* const* arr_data = *reinterpret_cast<void* const* const*>(static_cast<const uint8_t*>(out_path) + 0x08);

        bool match = (fast_cost == van_cost) && (static_cast<size_t>(new_sz - orig_sz) == fast_path.size());
        if (match && arr_data != nullptr) {
            for (size_t i = 0; i < fast_path.size(); ++i) {
                if (arr_data[orig_sz + static_cast<int32_t>(i)] != fast_path[i]) {
                    match = false;
                    break;
                }
            }
        }
        ++ts->verify_checks;
        if (!match) {
            ++ts->verify_mismatches;
            if (g_s4a.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4a_logf("OPT_S4_AI VERIFY MISMATCH [S4A2a SafePath]: fast_cost=%lld van_cost=%lld fast_len=%zu van_len=%d can_resume=%d",
                         static_cast<long long>(fast_cost), static_cast<long long>(van_cost),
                         fast_path.size(), new_sz - orig_sz, can_resume ? 1 : 0);
            }
        }
        *out_cost = van_cost;
        return out_cost;
    }

    if (found_idx >= 0) {
        for (const S4AiPathNode32* cur = &sc->nodes[found_idx]; cur != nullptr; cur = cur->parent) {
            void* sys_val = cur->sys_ptr;
            const int32_t cur_sz = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(out_path) + 0x14);
            g_s4a.fn_pdx_ptr_arr_insert(out_path, cur_sz, &sys_val);
        }
    }
    *out_cost = fast_cost;
    return out_cost;
}

// ============================================================================
// S4A3: Generation-Stamped & Resumable Fleet Pathfinding (0x00f83cf0, 0x00f847b0)
// ============================================================================
inline uint8_t fleetpath_get_node_state(S4AiFleetPathScratch* sc, int32_t v) noexcept {
    return (sc->node_gen[v] == sc->cur_node_gen) ? sc->state[v] : 0u;
}

inline bool country_can_use_bypass_fleet(
    const uint8_t*  country,
    const uint8_t*  bp,
    S4AiThreadSlot* slot,
    bool            in_ai,
    uint64_t        ai_epoch) noexcept
{
    if (!country || !bp) return false;
    // Exact match to 0x008239b0: call bp->vt[+8](bp)
    const auto* vt = *reinterpret_cast<void* const* const*>(bp);
    const auto fn_valid = reinterpret_cast<uint8_t (__fastcall*)(const void*)>(vt[1]);
    if (fn_valid(bp) == 0u) return false;

    const uint32_t bp_idx   = (*reinterpret_cast<const uint32_t*>(bp + s4_ai_rva::kBypassHandleOff)) & 0x00FFFFFFu;
    const uint32_t cache_sz = *reinterpret_cast<const uint32_t*>(country + s4_ai_rva::kCountryBpCacheCntOff);
    if (bp_idx < cache_sz) {
        const uint8_t* cache_arr = *reinterpret_cast<const uint8_t* const*>(country + s4_ai_rva::kCountryBpCacheDataOff);
        return cache_arr[bp_idx] != 0u;
    }
    return bypass_can_use_cached(bp, country, slot, in_ai, ai_epoch) != 0u;
}

inline int64_t calc_fleet_bypass_edge_cost(
    const uint8_t* dst_bp,
    const uint8_t* sys_v,
    const uint8_t* ctx_b,
    const uint8_t* sb_pool,
    const uint8_t* null_sb) noexcept
{
    // Exact match to 0x008541ee..0x00854209
    const uint8_t* const bp_type = *reinterpret_cast<const uint8_t* const*>(dst_bp + s4_ai_rva::kBypassTypePtrOff);
    int64_t cost = s4_ai_rva::kFixedPointOne;
    if (bp_type != nullptr) {
        const int32_t wu = *reinterpret_cast<const int32_t*>(bp_type + s4_ai_rva::kBpTypeWindupOff);
        const int32_t wd = *reinterpret_cast<const int32_t*>(bp_type + s4_ai_rva::kBpTypeWinddownOff);
        cost = (static_cast<int64_t>(wu + wd) + 1LL) * s4_ai_rva::kFixedPointOne;
    }

    // Exact match to 0x00f8a244..0x00f8a2ec (2x hazard multiplier when bit 2 of flags_1c == 0)
    const uint32_t ctx_flags = *reinterpret_cast<const uint32_t*>(ctx_b + 0x1c);
    if (((ctx_flags >> 2) & 1u) == 0u) {
        const void*   country  = *reinterpret_cast<void* const*>(ctx_b + 0x08);
        const int32_t field_18 = *reinterpret_cast<const int32_t*>(ctx_b + 0x18);
        if (g_s4a.fn_country_hazard_check(country, sys_v, field_18) != 0u) {
            cost = s4_ai_fixed_mul_exact(cost, 200000LL);
        }
    }

    // Exact match to 0x00f8a2f1..0x00f8a34b (starbase cost bonus)
    const uint32_t sb_h = *reinterpret_cast<const uint32_t*>(sys_v + s4_ai_rva::kGalObjStarbaseHandleOff);
    const uint8_t* const sb = resolve_pool_obj<s4_ai_rva::kStarbaseHandleOff>(sb_pool, null_sb, sb_h);
    if (sb != nullptr) {
        const uint8_t* const iface = sb + s4_ai_rva::kStarbaseValidIfaceOff;
        const auto* const vt = *reinterpret_cast<void* const* const*>(iface);
        const auto fn_valid = reinterpret_cast<uint8_t (__fastcall*)(const void*)>(vt[1]);
        if (fn_valid(iface) != 0u) {
            cost += *reinterpret_cast<const int64_t*>(g_s4a.exe_base + s4_ai_rva::kFleetStarbaseCostGlobal);
        }
    }
    return cost;
}

inline void fleetpath_relax_edge(
    S4AiFleetPathScratch* sc,
    S4AiMinHeap&          heap,
    int32_t               u_idx,
    int32_t               v_idx,
    void*                 sys_v,
    int64_t               edge_cost,
    int32_t               is_bypass) noexcept
{
    S4AiPathNode32* const node_u = &sc->nodes[u_idx];
    S4AiPathNode32* const node_v = &sc->nodes[v_idx];
    const int64_t         cand_g = node_u->g_cost + edge_cost;
    const uint32_t        cand_h = node_u->hops + 1u;

    const uint8_t st = fleetpath_get_node_state(sc, v_idx);
    if (st == 1u) {
        if (cand_g < node_v->g_cost || (cand_g == node_v->g_cost && cand_h < node_v->hops)) {
            node_v->parent    = node_u;
            node_v->g_cost    = cand_g;
            node_v->is_bypass = is_bypass;
            node_v->hops      = cand_h;
            heap.decrease_key(v_idx, cand_g);
        }
    } else if (st == 0u) {
        sc->node_gen[v_idx] = sc->cur_node_gen;
        sc->state[v_idx]    = 1u;
        node_v->sys_ptr     = sys_v;
        node_v->parent      = node_u;
        node_v->g_cost      = cand_g;
        node_v->is_bypass   = is_bypass;
        node_v->hops        = cand_h;
        heap.push(v_idx, cand_g);
    }
}

void fleetpath_expand_node(
    S4AiFleetPathScratch* sc,
    S4AiMinHeap&          heap,
    int32_t               u_idx,
    int32_t               num_sys,
    const uint8_t*        gal_pool,
    const uint8_t*        null_gal,
    const uint8_t*        bp_pool,
    const uint8_t*        null_bp,
    const uint8_t*        sb_pool,
    const uint8_t*        null_sb,
    const void*           ctx,
    const void*           extra,
    FleetPassPredFn       pass_pred,
    S4AiThreadSlot*       slot,
    bool                  in_ai,
    uint64_t              ai_epoch) noexcept
{
    const auto* const sys_u  = static_cast<const uint8_t*>(sc->nodes[u_idx].sys_ptr);
    const auto* const ctx_b  = static_cast<const uint8_t*>(ctx);
    const auto* const country = *reinterpret_cast<const uint8_t* const*>(ctx_b + 0x08);
    const bool hyperlanes_on  = (((*reinterpret_cast<const uint32_t*>(ctx_b + 0x1c)) >> 3) & 1u) != 0u;

    auto eval_pass = [&](int32_t v_idx, const uint8_t* sys_v) noexcept -> uint8_t {
        if (sc->pass_gen[v_idx] == sc->cur_pass_gen) {
            return sc->pass_val[v_idx];
        }
        const int32_t r = pass_pred(sys_v, ctx, extra);
        const uint8_t rv = (r == 2) ? 2u : 0u;
        sc->pass_gen[v_idx] = sc->cur_pass_gen;
        sc->pass_val[v_idx] = rv;
        return rv;
    };

    // 1. Hyperlane edges
    if (hyperlanes_on) {
        const int32_t hcnt = *reinterpret_cast<const int32_t*>(sys_u + s4_ai_rva::kGalObjHyperCntOff);
        const uint8_t* const hdata = *reinterpret_cast<const uint8_t* const*>(sys_u + s4_ai_rva::kGalObjHyperDataOff);
        for (int32_t e = 0; e < hcnt; ++e) {
            const uint32_t h = *reinterpret_cast<const uint32_t*>(
                hdata + static_cast<size_t>(e) * s4_ai_rva::kHyperlaneStride + s4_ai_rva::kHyperlaneTargetOff);
            const int16_t v_s16 = static_cast<int16_t>(h & 0xFFFFu);
            if (v_s16 < 0 || static_cast<int32_t>(v_s16) >= num_sys) continue;
            const int32_t v = static_cast<int32_t>(v_s16);
            if (fleetpath_get_node_state(sc, v) >= 2u) continue;

            const uint8_t* const sys_v = resolve_pool_obj<s4_ai_rva::kGalObjHandleOff>(gal_pool, null_gal, h);
            if (sys_v == sys_u) continue;
            if (g_s4a.fn_fleet_hyper_allow(sys_u, sys_v, ctx) == 0u) continue;

            if (eval_pass(v, sys_v) == 2u) {
                sc->node_gen[v] = sc->cur_node_gen;
                sc->state[v]    = 3u;
                continue;
            }
            int64_t cost = 0;
            g_s4a.fn_fleet_edge_cost(&cost, sys_u, sys_v, e, ctx);
            fleetpath_relax_edge(sc, heap, u_idx, v, const_cast<uint8_t*>(sys_v), cost, 0);
        }
    }

    // 2. Bypass edges (direct O(K) enumeration, zero TLS+0x378 writes, exact cost math!)
    const int32_t bp_cnt = *reinterpret_cast<const int32_t*>(sys_u + s4_ai_rva::kGalObjBpCntOff);
    if (bp_cnt > 0) {
        const uint32_t* const bp_handles = *reinterpret_cast<const uint32_t* const*>(sys_u + s4_ai_rva::kGalObjBpDataOff);
        for (int32_t bi = 0; bi < bp_cnt; ++bi) {
            const uint8_t* const src_bp = resolve_pool_obj<s4_ai_rva::kBypassHandleOff>(bp_pool, null_bp, bp_handles[bi]);
            if (!country_can_use_bypass_fleet(country, src_bp, slot, in_ai, ai_epoch)) continue;

            const int32_t conn_cnt = *reinterpret_cast<const int32_t*>(src_bp + s4_ai_rva::kBypassConnCntOff);
            if (conn_cnt <= 0) continue;
            const uint32_t* const conn_handles = *reinterpret_cast<const uint32_t* const*>(src_bp + s4_ai_rva::kBypassConnDataOff);
            for (int32_t ci = 0; ci < conn_cnt; ++ci) {
                const uint8_t* const dst_bp = resolve_pool_obj<s4_ai_rva::kBypassHandleOff>(bp_pool, null_bp, conn_handles[ci]);
                if (!country_can_use_bypass_fleet(country, dst_bp, slot, in_ai, ai_epoch)) continue;

                const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + s4_ai_rva::kBypassSystemOff);
                const int16_t v_s16 = static_cast<int16_t>(dst_sys_h & 0xFFFFu);
                if (v_s16 < 0 || static_cast<int32_t>(v_s16) >= num_sys) continue;
                const int32_t v = static_cast<int32_t>(v_s16);
                if (fleetpath_get_node_state(sc, v) >= 2u) continue;

                const uint8_t* const sys_v = resolve_pool_obj<s4_ai_rva::kGalObjHandleOff>(gal_pool, null_gal, dst_sys_h);
                if (sys_v == sys_u) continue;

                if (eval_pass(v, sys_v) == 2u) {
                    sc->node_gen[v] = sc->cur_node_gen;
                    sc->state[v]    = 3u;
                    continue;
                }
                const int64_t cost = calc_fleet_bypass_edge_cost(dst_bp, sys_v, ctx_b, sb_pool, null_sb);
                fleetpath_relax_edge(sc, heap, u_idx, v, const_cast<uint8_t*>(sys_v), cost, 1);
            }
        }
    }
}

template <uint8_t kVariant>
int64_t* fleet_find_path_impl(
    int64_t*    out_cost,
    void*       src_sys,
    void*       dst_sys,
    void*       out_list,
    const void* ctx,
    const void* extra)
{
    const FleetFindPathFn orig_fn   = (kVariant == 0u) ? g_s4a.orig_fleet_path_std : g_s4a.orig_fleet_path_alt;
    const FleetPassPredFn pass_pred = (kVariant == 0u) ? g_s4a.fn_fleet_pass_std   : g_s4a.fn_fleet_pass_alt;

    S4AiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_thread_stats(&slot);
    ++ts->fleetpath_calls;

    const uint8_t* const gal_pool = read_global_ptr(s4_ai_rva::kGalObjPoolPtr);
    const uint8_t* const null_gal = read_global_ptr(s4_ai_rva::kNullGalObjPtr);
    const uint8_t* const bp_pool  = read_global_ptr(s4_ai_rva::kBypassPoolPtr);
    const uint8_t* const null_bp  = read_global_ptr(s4_ai_rva::kNullBypassPtr);
    const uint8_t* const sb_pool  = read_global_ptr(s4_ai_rva::kStarbasePoolPtr);
    const uint8_t* const null_sb  = read_global_ptr(s4_ai_rva::kNullStarbasePtr);

    if (!out_cost || !src_sys || !dst_sys || !out_list || !ctx || !extra || !gal_pool) {
        ++ts->fleetpath_fallbacks;
        return orig_fn(out_cost, src_sys, dst_sys, out_list, ctx, extra);
    }

    const int32_t num_sys = *reinterpret_cast<const int32_t*>(gal_pool + s4_ai_rva::kPoolMaxIdOff) + 1;
    if (num_sys <= 0 || num_sys > kMaxPathNodes) {
        ++ts->fleetpath_fallbacks;
        return orig_fn(out_cost, src_sys, dst_sys, out_list, ctx, extra);
    }

    const uint32_t src_h   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(src_sys) + s4_ai_rva::kGalObjHandleOff);
    const int32_t  src_idx = static_cast<int32_t>(src_h & 0x00FFFFFFu);
    if (src_idx >= num_sys) {
        *out_cost = s4_ai_rva::kUnreachableCost;
        return out_cost;
    }
    const int16_t src_s16 = static_cast<int16_t>(src_h & 0xFFFFu);
    if (src_s16 < 0 || static_cast<int32_t>(src_s16) != src_idx) {
        ++ts->fleetpath_fallbacks;
        return orig_fn(out_cost, src_sys, dst_sys, out_list, ctx, extra);
    }

    S4AiFleetPathScratch* const sc = ensure_fleetpath_scratch(slot);
    if (!sc) {
        ++ts->fleetpath_fallbacks;
        return orig_fn(out_cost, src_sys, dst_sys, out_list, ctx, extra);
    }

    uint64_t ctx_words[4]{};
    std::memcpy(ctx_words, ctx, sizeof(ctx_words));
    const auto* const extra_b   = static_cast<const uint8_t*>(extra);
    const void* const extra_ptr = *reinterpret_cast<void* const*>(extra_b + 0x00);
    const uint32_t    extra_u32 = *reinterpret_cast<const uint32_t*>(extra_b + 0x08);

    uint64_t ai_epoch = 0;
    const bool in_ai = query_in_parallel_ai(&ai_epoch);

    const uint32_t dst_h = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(dst_sys) + s4_ai_rva::kGalObjHandleOff);
    const int32_t  dst_idx = static_cast<int32_t>(dst_h & 0x00FFFFFFu);
    const bool     dst_idx_valid = (dst_idx >= 0 && dst_idx < num_sys && static_cast<int32_t>(static_cast<int16_t>(dst_h & 0xFFFFu)) == dst_idx);

    const bool can_resume =
        in_ai && sc->resumable_valid &&
        sc->res_variant      == kVariant &&
        sc->res_epoch        == ai_epoch &&
        sc->res_num_sys      == num_sys &&
        sc->res_src_idx      == src_idx &&
        sc->res_src_sys      == src_sys &&
        sc->res_ctx_words[0] == ctx_words[0] &&
        sc->res_ctx_words[1] == ctx_words[1] &&
        sc->res_ctx_words[2] == ctx_words[2] &&
        sc->res_ctx_words[3] == ctx_words[3] &&
        sc->res_extra_ptr    == extra_ptr &&
        sc->res_extra_u32    == extra_u32;

    int32_t found_idx = -1;
    if (can_resume) {
        const uint8_t dst_st = dst_idx_valid ? fleetpath_get_node_state(sc, dst_idx) : 0u;
        if (dst_st == 2u && sc->nodes[dst_idx].sys_ptr == dst_sys) {
            ++ts->fleetpath_cache_hits;
            found_idx = dst_idx;
        } else if (dst_st == 3u || sc->exhausted) {
            ++ts->fleetpath_cache_hits;
            found_idx = -1;
        } else {
            ++ts->fleetpath_resumed;
            S4AiMinHeap heap{ sc->heap_buf, sc->heap_pos, sc->heap_size, kMaxPathNodes };
            if (sc->paused_node >= 0) {
                const int32_t p = sc->paused_node;
                sc->paused_node = -1;
                fleetpath_expand_node(sc, heap, p, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                      sb_pool, null_sb, ctx, extra, pass_pred, slot, in_ai, ai_epoch);
            }
            while (heap.size > 0) {
                const int32_t u = heap.pop_min();
                sc->state[u] = 2u;
                if (sc->nodes[u].sys_ptr == dst_sys) {
                    sc->paused_node = u;
                    found_idx       = u;
                    break;
                }
                fleetpath_expand_node(sc, heap, u, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                      sb_pool, null_sb, ctx, extra, pass_pred, slot, in_ai, ai_epoch);
            }
            sc->heap_size = heap.size;
            if (found_idx < 0) {
                sc->exhausted = true;
            }
        }
    } else {
        ++ts->fleetpath_fresh;
        if (++sc->cur_node_gen == 0u) {
            std::memset(sc->node_gen, 0, sizeof(sc->node_gen));
            sc->cur_node_gen = 1u;
        }
        if (++sc->cur_pass_gen == 0u) {
            std::memset(sc->pass_gen, 0, sizeof(sc->pass_gen));
            sc->cur_pass_gen = 1u;
        }
        sc->resumable_valid  = in_ai;
        sc->exhausted        = false;
        sc->res_variant      = kVariant;
        sc->res_epoch        = ai_epoch;
        sc->res_num_sys      = num_sys;
        sc->res_src_idx      = src_idx;
        sc->res_src_sys      = src_sys;
        std::memcpy(sc->res_ctx_words, ctx_words, sizeof(ctx_words));
        sc->res_extra_ptr    = extra_ptr;
        sc->res_extra_u32    = extra_u32;
        sc->paused_node      = -1;

        sc->node_gen[src_idx] = sc->cur_node_gen;
        sc->state[src_idx]    = 1u;
        sc->nodes[src_idx]    = { src_sys, nullptr, 0LL, 0, 0u };

        S4AiMinHeap heap{ sc->heap_buf, sc->heap_pos, 0, kMaxPathNodes };
        heap.push(src_idx, 0LL);

        while (heap.size > 0) {
            const int32_t u = heap.pop_min();
            sc->state[u] = 2u;
            if (sc->nodes[u].sys_ptr == dst_sys) {
                sc->paused_node = u;
                found_idx       = u;
                break;
            }
            fleetpath_expand_node(sc, heap, u, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                  sb_pool, null_sb, ctx, extra, pass_pred, slot, in_ai, ai_epoch);
        }
        sc->heap_size = heap.size;
        if (found_idx < 0) {
            sc->exhausted = true;
        }
    }

    const int64_t fast_cost = (found_idx >= 0) ? sc->nodes[found_idx].g_cost : s4_ai_rva::kUnreachableCost;

    if (should_verify_sample(slot)) {
        struct PathItem { uint32_t sys_h; int32_t is_bp; };
        std::vector<PathItem> fast_items;
        if (found_idx >= 0) {
            for (const S4AiPathNode32* cur = &sc->nodes[found_idx]; cur != nullptr; cur = cur->parent) {
                const uint32_t sh = cur->sys_ptr
                    ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(cur->sys_ptr) + s4_ai_rva::kGalObjHandleOff)
                    : 0xFFFFFFFFu;
                fast_items.push_back({ sh, cur->is_bypass });
            }
            // 0x00f89740 prepends while walking dst->src, so list order is src->dst (reverse of fast_items!)
            std::reverse(fast_items.begin(), fast_items.end());
        }
        int64_t van_cost = 0;
        orig_fn(&van_cost, src_sys, dst_sys, out_list, ctx, extra);
        const auto* const list_b = static_cast<const uint8_t*>(out_list);
        const int32_t van_cnt = *reinterpret_cast<const int32_t*>(list_b + 0x18);
        bool match = (fast_cost == van_cost) && (static_cast<size_t>(van_cnt) == fast_items.size());
        if (match) {
            const uint8_t* node = *reinterpret_cast<const uint8_t* const*>(list_b + 0x08);
            for (size_t i = 0; i < fast_items.size(); ++i) {
                if (!node) { match = false; break; }
                const uint32_t vh = *reinterpret_cast<const uint32_t*>(node + 0x00);
                const int32_t  vb = *reinterpret_cast<const int32_t*>(node + 0x04);
                if (vh != fast_items[i].sys_h || vb != fast_items[i].is_bp) {
                    match = false;
                    break;
                }
                node = *reinterpret_cast<const uint8_t* const*>(node + 0x10);
            }
        }
        ++ts->verify_checks;
        if (!match) {
            ++ts->verify_mismatches;
            if (g_s4a.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4a_logf("OPT_S4_AI VERIFY MISMATCH [S4A3 FleetPath v%u]: fast_cost=%lld van_cost=%lld fast_len=%zu van_len=%d",
                         static_cast<unsigned>(kVariant),
                         static_cast<long long>(fast_cost), static_cast<long long>(van_cost),
                         fast_items.size(), van_cnt);
            }
        }
        *out_cost = van_cost;
        return out_cost;
    }

    if (found_idx >= 0) {
        const int64_t* const emitted_cost = g_s4a.fn_fleet_emit_list(&sc->nodes[found_idx], nullptr, out_list);
        *out_cost = *emitted_cost;
    } else {
        *out_cost = s4_ai_rva::kUnreachableCost;
    }
    return out_cost;
}

int64_t* __fastcall detour_fleet_path_std(
    int64_t* out_cost, void* src_sys, void* dst_sys, void* out_list, const void* ctx, const void* extra)
{
    return fleet_find_path_impl<0u>(out_cost, src_sys, dst_sys, out_list, ctx, extra);
}

int64_t* __fastcall detour_fleet_path_alt(
    int64_t* out_cost, void* src_sys, void* dst_sys, void* out_list, const void* ctx, const void* extra)
{
    return fleet_find_path_impl<1u>(out_cost, src_sys, dst_sys, out_list, ctx, extra);
}

// ============================================================================
// S4A4: O(N) Distance-Key Precompute for AI Fleet Sort (0x00d40030, 0x00d3ff30)
// ============================================================================
struct FleetSortKeyCtx {
    const uint8_t*   gal_pool;
    const uint8_t*   null_gal;
    const void*      country;
    const void*      target_sys;
    S4AiThreadStats* ts;

    // Tiny per-sort open-addressed system dedup cache (most empires' fleets share rally systems)
    static constexpr uint32_t kDedupCap  = 64u;
    static constexpr uint32_t kDedupMask = kDedupCap - 1u;
    const void* sys_keys[kDedupCap]  = {};
    int64_t     sys_dists[kDedupCap] = {};
};

int64_t fleet_sort_key_fn(void* item, void* raw_ctx) {
    auto* const ctx = static_cast<FleetSortKeyCtx*>(raw_ctx);
    const auto* const f = static_cast<const uint8_t*>(item);
    const int32_t coord_state = *reinterpret_cast<const int32_t*>(f + s4_ai_rva::kFleetCoordStateOff);
    const uint32_t sys_h = (coord_state == 4)
        ? *reinterpret_cast<const uint32_t*>(f + s4_ai_rva::kFleetSysHandleAltOff)
        : *reinterpret_cast<const uint32_t*>(f + s4_ai_rva::kFleetSysHandleNormOff);
    const void* const fleet_sys = resolve_pool_obj<s4_ai_rva::kGalObjHandleOff>(ctx->gal_pool, ctx->null_gal, sys_h);

    const uint32_t h0 = static_cast<uint32_t>((reinterpret_cast<uintptr_t>(fleet_sys) >> 6) * 2654435761u) & FleetSortKeyCtx::kDedupMask;
    for (uint32_t p = 0u; p < 8u; ++p) {
        const uint32_t idx = (h0 + p) & FleetSortKeyCtx::kDedupMask;
        if (ctx->sys_keys[idx] == fleet_sys) {
            ++ctx->ts->fleetsort_dist_deduped;
            return ctx->sys_dists[idx];
        }
        if (ctx->sys_keys[idx] == nullptr) {
            int64_t dist = 0;
            g_s4a.fn_calc_sys_dist(&dist, ctx->country, fleet_sys, ctx->target_sys);
            ++ctx->ts->fleetsort_dist_evals;
            ctx->sys_keys[idx]  = fleet_sys;
            ctx->sys_dists[idx] = dist;
            return dist;
        }
    }

    int64_t dist = 0;
    g_s4a.fn_calc_sys_dist(&dist, ctx->country, fleet_sys, ctx->target_sys);
    ++ctx->ts->fleetsort_dist_evals;
    return dist;
}

void fleet_sort_range_fast(void** first, void** last, const void* cmp, S4AiThreadSlot* slot, S4AiThreadStats* ts) {
    const ptrdiff_t n = last - first;
    if (n <= 1 || !cmp) return;

    ++ts->fleetsort_calls;
    ts->fleetsort_items += static_cast<uint64_t>(n);

    const uint8_t* const gal_pool = read_global_ptr(s4_ai_rva::kGalObjPoolPtr);
    const uint8_t* const null_gal = read_global_ptr(s4_ai_rva::kNullGalObjPtr);

    const auto* const cmp_b      = static_cast<const uint8_t*>(cmp);
    const void* const* const country_pp = *reinterpret_cast<const void* const* const*>(cmp_b + 0x00);
    const uint8_t* const target  = *reinterpret_cast<const uint8_t* const*>(cmp_b + 0x08);
    if (!country_pp || !target) return;

    const uint32_t target_h = *reinterpret_cast<const uint32_t*>(target + 0x18);
    const void* const target_sys = resolve_pool_obj<s4_ai_rva::kGalObjHandleOff>(gal_pool, null_gal, target_h);

    const bool do_verify = should_verify_sample(slot);
    std::vector<void*> van_copy;
    if (do_verify) {
        van_copy.assign(first, last);
    }

    FleetSortKeyCtx kctx{};
    kctx.gal_pool   = gal_pool;
    kctx.null_gal   = null_gal;
    kctx.country    = *country_pp;
    kctx.target_sys = target_sys;
    kctx.ts         = ts;

    s4_ai_stable_sort_by_key(first, last, &fleet_sort_key_fn, &kctx);

    if (do_verify) {
        g_s4a.orig_fleet_insert_sort(van_copy.data(), van_copy.data() + van_copy.size(), cmp);
        bool match = true;
        for (size_t i = 0; i < van_copy.size(); ++i) {
            if (first[i] != van_copy[i]) {
                match = false;
                break;
            }
        }
        ++ts->verify_checks;
        if (!match) {
            ++ts->verify_mismatches;
            if (g_s4a.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4a_logf("OPT_S4_AI VERIFY MISMATCH [S4A4 FleetSort]: n=%td", n);
            }
        }
    }
}

void __fastcall detour_ai_fleet_stable_sort(
    void** first, void** last, int64_t /*count*/, void** /*buf*/, int64_t /*buf_cap*/, const void* cmp)
{
    S4AiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_thread_stats(&slot);
    fleet_sort_range_fast(first, last, cmp, slot, ts);
}

void** __fastcall detour_ai_fleet_insert_sort(void** first, void** last, const void* cmp) {
    S4AiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_thread_stats(&slot);
    fleet_sort_range_fast(first, last, cmp, slot, ts);
    return last;
}

// ============================================================================
// S4A5: Planet Available Job Slots Hash Cache (0x00c44b70 + 0x00f03f80)
// ============================================================================
void __fastcall detour_nplanetjobs_avail_pass(void* ctx) {
    S4AiThreadStats* const ts = get_thread_stats();
    ++ts->avail_passes;
    if (g_s4a.avail_pass_depth.fetch_add(1, std::memory_order_acq_rel) == 0) {
        g_s4a.avail_pass_gen.fetch_add(1u, std::memory_order_release);
    }
    g_s4a.orig_nplanetjobs_avail(ctx);
    g_s4a.avail_pass_depth.fetch_sub(1, std::memory_order_acq_rel);
}

int64_t* __fastcall detour_planet_get_avail_job_slots(void* planet, int64_t* out_val, void* job) {
    S4AiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_thread_stats(&slot);
    ++ts->jobslots_calls;

    if (!planet || !out_val || !job) {
        return g_s4a.orig_planet_avail_jobs(planet, out_val, job);
    }

    // Exact match to 0x00f03f89..0x00f03faa -> 0x00f041af (-100000LL sentinel!)
    const auto* const job_b = static_cast<const uint8_t*>(job);
    const auto* const vt = *reinterpret_cast<void* const* const*>(job_b);
    const auto fn_valid = reinterpret_cast<uint8_t (__fastcall*)(void*)>(vt[1]);
    if (fn_valid(job) == 0u || ((job_b[s4_ai_rva::kJobActiveFlagOff] & 1u) == 0u)) {
        ++ts->jobslots_invalid;
        *out_val = s4_ai_rva::kUnreachableCost;
        return out_val;
    }

    const auto* const p_b = static_cast<const uint8_t*>(planet);
    const int64_t p1148 = static_cast<int64_t>(*reinterpret_cast<const int32_t*>(p_b + s4_ai_rva::kPlanetPopScaleIntOff))
                        * s4_ai_rva::kFixedPointOne;
    const int64_t p1140 = *reinterpret_cast<const int64_t*>(p_b + s4_ai_rva::kPlanetPopScaleFixOff);

    const int32_t id0 = *reinterpret_cast<const int32_t*>(job_b + s4_ai_rva::kJobModId0Off);
    const int32_t id1 = *reinterpret_cast<const int32_t*>(job_b + s4_ai_rva::kJobModId1Off);
    const int32_t id2 = *reinterpret_cast<const int32_t*>(job_b + s4_ai_rva::kJobModId2Off);

    const uint8_t* const m_b   = p_b + s4_ai_rva::kPlanetModContOff;
    const int32_t        count = *reinterpret_cast<const int32_t*>(m_b + s4_ai_rva::kModCountOff);

    int64_t v0 = 0;
    int64_t v1 = 0;
    int64_t v2 = 0;

    if (count > 0) {
        const int32_t* const ids      = *reinterpret_cast<const int32_t* const*>(m_b + s4_ai_rva::kModIdsPtrOff);
        const int64_t* const vals     = *reinterpret_cast<const int64_t* const*>(m_b + s4_ai_rva::kModValsPtrOff);
        const uint8_t* const mod_defs = read_global_ptr(s4_ai_rva::kModDefsTablePtr);

        bool used_hash = false;
        if (slot != nullptr && g_s4a.avail_pass_depth.load(std::memory_order_acquire) > 0) {
            const uint64_t pass_gen = g_s4a.avail_pass_gen.load(std::memory_order_acquire);
            S4AiPlanetModCache& pmc = slot->planet_mod_cache;
            if (pmc.pass_gen != pass_gen || pmc.planet != planet ||
                pmc.ids_ptr != ids || pmc.ids_count != count)
            {
                pmc.build(pass_gen, planet, ids, vals, count, mod_defs);
                ++ts->jobslots_hash_builds;
            }
            if (!pmc.overflow) {
                ++ts->jobslots_hash_hits;
                if (p1148 > 0) v0 = pmc.lookup(id0);
                if (p1140 > 0) v1 = pmc.lookup(id1);
                v2 = pmc.lookup(id2);
                used_hash = true;
            }
        }

        if (!used_hash) {
            ++ts->jobslots_scan_fast;
            int64_t vals3[3] = { 0, 0, 0 };
            s4_ai_mod_lookup_3id(
                ids, vals, count,
                (p1148 > 0) ? id0 : S4AiPlanetModCache::kEmptyKey,
                (p1140 > 0) ? id1 : S4AiPlanetModCache::kEmptyKey,
                id2,
                vals3,
                mod_defs,
                g_s4a.has_avx2);
            v0 = vals3[0];
            v1 = vals3[1];
            v2 = vals3[2];
        }
    }

    const int64_t prod0 = (p1148 > 0) ? s4_ai_fixed_mul_exact(p1148, v0) : 0LL;
    const int64_t prod1 = (p1140 > 0) ? s4_ai_fixed_mul_exact(p1140, v1) : 0LL;
    const int64_t fast_res = v2 + prod1 + prod0;

    if (should_verify_sample(slot)) {
        int64_t van_res = 0;
        g_s4a.orig_planet_avail_jobs(planet, &van_res, job);
        ++ts->verify_checks;
        if (fast_res != van_res) {
            ++ts->verify_mismatches;
            if (g_s4a.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4a_logf("OPT_S4_AI VERIFY MISMATCH [S4A5a JobSlots]: fast=%lld van=%lld p1148=%lld p1140=%lld ids=(%d,%d,%d) cnt=%d",
                         static_cast<long long>(fast_res), static_cast<long long>(van_res),
                         static_cast<long long>(p1148), static_cast<long long>(p1140),
                         id0, id1, id2, count);
            }
        }
        *out_val = van_res;
        return out_val;
    }

    *out_val = fast_res;
    return out_val;
}

// ============================================================================
// S4A6: Cross-Phase CTrigger Devirtualizer & Iterative Evaluator
//       (0x003dc8a0, 0x003de720, 0x01afbe50)
// ============================================================================
inline uint32_t trig_vt_hash(uintptr_t vt) noexcept {
    return static_cast<uint32_t>(((vt >> 3) * 11400714819323198485ULL) >> 52) & kTrigTableMask;
}

inline const TrigVtableEntry* trig_vt_lookup(uintptr_t vt) noexcept {
    uint32_t idx = trig_vt_hash(vt);
    for (uint32_t p = 0u; p < 32u; ++p) {
        const TrigVtableEntry& e = g_s4a.trig_table[idx];
        if (e.vtable == vt) return &e;
        if (e.vtable == 0u) return nullptr;
        idx = (idx + 1u) & kTrigTableMask;
    }
    return nullptr;
}

bool trig_vt_insert(uintptr_t vt, uint64_t mask, TriggerEvalFn eval_fn, uint8_t kind) noexcept {
    uint32_t idx = trig_vt_hash(vt);
    for (uint32_t p = 0u; p < 32u; ++p) {
        TrigVtableEntry& e = g_s4a.trig_table[idx];
        if (e.vtable == vt) return false;
        if (e.vtable == 0u) {
            e.vtable  = vt;
            e.mask    = mask;
            e.eval_fn = eval_fn;
            e.kind    = kind;
            return true;
        }
        idx = (idx + 1u) & kTrigTableMask;
    }
    return false;
}

void build_trigger_vtable_index(uintptr_t exe_base) noexcept {
    std::memset(g_s4a.trig_table, 0, sizeof(g_s4a.trig_table));
    g_s4a.trig_vtables_indexed  = 0;
    g_s4a.trig_vtables_and      = 0;
    g_s4a.trig_vtables_or       = 0;
    g_s4a.trig_vtables_scripted = 0;
    g_s4a.trig_vtables_leaf     = 0;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe_base);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(exe_base + static_cast<size_t>(dos->e_lfanew));
    if (!nt || nt->Signature != IMAGE_NT_SIGNATURE) return;

    uintptr_t text_lo  = 0, text_hi  = 0;
    uintptr_t rdata_lo = 0, rdata_hi = 0;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uintptr_t va_lo = exe_base + sec->VirtualAddress;
        const uintptr_t va_hi = va_lo + sec->Misc.VirtualSize;
        if (std::memcmp(sec->Name, ".text", 5) == 0) {
            text_lo = va_lo;
            text_hi = va_hi;
        } else if (std::memcmp(sec->Name, ".rdata", 6) == 0) {
            rdata_lo = va_lo;
            rdata_hi = va_hi;
        }
    }
    if (text_lo == 0 || rdata_lo == 0 || rdata_hi <= rdata_lo + 24u * 8u) return;

    g_s4a.text_lo               = text_lo;
    g_s4a.text_hi               = text_hi;
    g_s4a.rdata_lo              = rdata_lo;
    g_s4a.rdata_hi              = rdata_hi;
    const uintptr_t va_eval     = exe_base + s4_ai_rva::kTriggerEvaluate;
    const uintptr_t va_chk      = exe_base + s4_ai_rva::kTriggerCheckScope;
    const uintptr_t va_and      = exe_base + s4_ai_rva::kAndTriggerEvalImpl;
    const uintptr_t va_or       = exe_base + s4_ai_rva::kOrTriggerEvalImpl;
    const uintptr_t va_scripted = exe_base + s4_ai_rva::kScriptedTriggerEvalImpl;
    g_s4a.va_trigger_eval       = va_eval;
    g_s4a.va_trigger_chk_scope  = va_chk;

    const auto* const qwords = reinterpret_cast<const uintptr_t*>(rdata_lo);
    const size_t total_q = (rdata_hi - rdata_lo) / sizeof(uintptr_t);
    if (total_q <= 26u) return;
    const size_t limit_q = total_q - 26u;

    for (size_t i = 0; i < limit_q; ++i) {
        if (qwords[i + 2] != va_eval) continue;
        if (qwords[i + 23] != va_chk) continue;

        const uintptr_t fn_impl = qwords[i + 3];
        if (fn_impl == va_and && qwords[i + 25] >= text_lo && qwords[i + 25] < text_hi) {
            g_s4a.va_composite_check_sync = qwords[i + 25];
        }
        const uintptr_t fn_mask = qwords[i + 14];
        if (fn_impl < text_lo || fn_impl >= text_hi) continue;
        if (fn_mask < text_lo || fn_mask + 16u > text_hi) continue;

        uint64_t mask = 0;
        if (!s4_ai_decode_scope_mask_stub(reinterpret_cast<const uint8_t*>(fn_mask), 16u, &mask)) {
            continue;
        }

        uint8_t kind = kTrigKindLeaf;
        if (fn_impl == va_and)           kind = kTrigKindAnd;
        else if (fn_impl == va_or)       kind = kTrigKindOr;
        else if (fn_impl == va_scripted) kind = kTrigKindScripted;

        const uintptr_t vt_addr = rdata_lo + i * sizeof(uintptr_t);
        if (trig_vt_insert(vt_addr, mask, reinterpret_cast<TriggerEvalFn>(fn_impl), kind)) {
            ++g_s4a.trig_vtables_indexed;
            if (kind == kTrigKindAnd)           ++g_s4a.trig_vtables_and;
            else if (kind == kTrigKindOr)       ++g_s4a.trig_vtables_or;
            else if (kind == kTrigKindScripted) ++g_s4a.trig_vtables_scripted;
            else                                ++g_s4a.trig_vtables_leaf;
        }
    }
}

// Issue #2 UAF-Child Sanitizer for CCompositeTrigger::CheckSynchronized (vt[25] = +0xC8):
// Vanilla Stellaris can leave a freed child CTrigger* inside a parent's m_children array when
// heavy script mods fail macro/trigger resolution. Under Win32 LFH, [child+0] kept &CTrigger::vftable;
// under mimalloc, mi_free writes the intrusive free-list pointer into [child+0], faulting at 0x3DE366.
static bool seh_probe_live_trigger_ptr(
    const void* child,
    uintptr_t   rdata_lo,
    uintptr_t   rdata_hi,
    uintptr_t   text_lo,
    uintptr_t   text_hi,
    uintptr_t   va_eval,
    uintptr_t   va_chk,
    uintptr_t   va_guard_sync) noexcept
{
    const uintptr_t addr = reinterpret_cast<uintptr_t>(child);
    if (addr == 0u || (addr & 7u) != 0u) return false;
    __try {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(child);
        if ((vt & 7u) != 0u) return false;
        if (rdata_lo != 0u && (vt < rdata_lo || vt + 26u * sizeof(uintptr_t) > rdata_hi)) {
            return false;
        }
        const auto* const vq = reinterpret_cast<const uintptr_t*>(vt);
        if (va_eval != 0u && va_chk != 0u && vq[2] != va_eval && vq[23] != va_chk) {
            return false;
        }
        if (text_lo != 0u) {
            if (vq[3] < text_lo || vq[3] >= text_hi) return false;
            if (vq[25] != va_guard_sync && (vq[25] < text_lo || vq[25] >= text_hi)) return false;
        }
        // Abstract base ~CTrigger::vftable sets both pure-virtual slots vt[3] (EvalImpl)
        // and vt[14] (GetAllowedScopeMask) to _purecall.
        if (vq[3] == vq[14]) {
            uint64_t dummy_mask = 0;
            if (!s4_ai_decode_scope_mask_stub(reinterpret_cast<const uint8_t*>(vq[14]), 16u, &dummy_mask)) {
                return false;
            }
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

uint8_t __fastcall hk_composite_check_synchronized(void* self) noexcept {
    if (!self) return 1u;
    using CheckSyncFn = uint8_t (__fastcall*)(void*);
    const uintptr_t self_vt = *reinterpret_cast<const uintptr_t*>(self);
    const auto fn_is_sync = reinterpret_cast<CheckSyncFn>(
        reinterpret_cast<const uintptr_t*>(self_vt)[24]); // +0xC0 IsSynchronized
    if (fn_is_sync(self) == 0u) {
        const auto orig_fn = reinterpret_cast<CheckSyncFn>(g_s4a.va_composite_check_sync);
        return orig_fn ? orig_fn(self) : 0u;
    }

    auto* const tb = static_cast<uint8_t*>(self);
    int32_t cnt = *reinterpret_cast<const int32_t*>(tb + s4_ai_rva::kTrigChildrenCntOff);
    void** const kids = *reinterpret_cast<void***>(tb + s4_ai_rva::kTrigChildrenDataOff);
    if (cnt <= 0 || kids == nullptr) return 1u;

    const uintptr_t guard_va = reinterpret_cast<uintptr_t>(&hk_composite_check_synchronized);
    int32_t write_idx = 0;
    for (int32_t i = 0; i < cnt; ++i) {
        void* const child = kids[i];
        if (!seh_probe_live_trigger_ptr(
                child, g_s4a.rdata_lo, g_s4a.rdata_hi, g_s4a.text_lo, g_s4a.text_hi,
                g_s4a.va_trigger_eval, g_s4a.va_trigger_chk_scope, guard_va))
        {
            const uint32_t n = g_s4a.uaf_children_sanitized.fetch_add(1u, std::memory_order_relaxed);
            if (n < 16u) {
                s4a_logf("OPT_S4_AI: sanitized invalid/freed child CTrigger* %p at idx=%d/%d in parent=%p",
                         child, i, cnt, self);
            }
            continue;
        }
        kids[write_idx++] = child;
    }
    if (write_idx != cnt) {
        *reinterpret_cast<int32_t*>(tb + s4_ai_rva::kTrigChildrenCntOff) = write_idx;
        cnt = write_idx;
    }

    for (int32_t i = 0; i < cnt; ++i) {
        void* const child = kids[i];
        const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(child);
        const auto fn_chk = reinterpret_cast<CheckSyncFn>(
            reinterpret_cast<const uintptr_t*>(cvt)[25]); // +0xC8 CheckSynchronized
        if (fn_chk(child) == 0u) return 0u;
    }
    return 1u;
}

void install_composite_check_sync_guard() noexcept {
    g_s4a.check_sync_vt_patched = 0;
    if (g_s4a.rdata_lo == 0u || g_s4a.va_composite_check_sync == 0u) return;

    auto* const qwords = reinterpret_cast<uintptr_t*>(g_s4a.rdata_lo);
    const size_t total_q = (g_s4a.rdata_hi - g_s4a.rdata_lo) / sizeof(uintptr_t);
    if (total_q <= 26u) return;
    const size_t limit_q = total_q - 26u;
    const uintptr_t target_fn = g_s4a.va_composite_check_sync;
    const uintptr_t guard_fn  = reinterpret_cast<uintptr_t>(&hk_composite_check_synchronized);

    for (size_t i = 0; i < limit_q; ++i) {
        if (qwords[i + 2] != g_s4a.va_trigger_eval && qwords[i + 23] != g_s4a.va_trigger_chk_scope) {
            continue;
        }
        if (qwords[i + 25] != target_fn) continue;
        if (g_s4a.check_sync_vt_patched >= 256u) break;

        uintptr_t* const slot = &qwords[i + 25];
        DWORD old_prot = 0;
        if (VirtualProtect(slot, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *slot = guard_fn;
            DWORD dummy = 0;
            VirtualProtect(slot, sizeof(uintptr_t), old_prot, &dummy);
            g_s4a.patched_check_sync_slots[g_s4a.check_sync_vt_patched++] = slot;
        }
    }
}

void uninstall_composite_check_sync_guard() noexcept {
    const uintptr_t orig_fn = g_s4a.va_composite_check_sync;
    if (orig_fn != 0u) {
        for (uint32_t i = 0; i < g_s4a.check_sync_vt_patched; ++i) {
            uintptr_t* const slot = g_s4a.patched_check_sync_slots[i];
            if (!slot) continue;
            DWORD old_prot = 0;
            if (VirtualProtect(slot, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                *slot = orig_fn;
                DWORD dummy = 0;
                VirtualProtect(slot, sizeof(uintptr_t), old_prot, &dummy);
            }
            g_s4a.patched_check_sync_slots[i] = nullptr;
        }
    }
    g_s4a.check_sync_vt_patched = 0;
}

inline bool check_scope_valid_cached(void* scope, int8_t* scope_valid_cache) noexcept {
    if (*scope_valid_cache < 0) {
        const auto* const vt = *reinterpret_cast<void* const* const*>(scope);
        const auto fn_is_valid = reinterpret_cast<uint8_t (__fastcall*)(void*)>(vt[7]); // +0x38
        *scope_valid_cache = (fn_is_valid(scope) != 0u) ? 1 : 0;
    }
    return *scope_valid_cache != 0;
}

uint8_t eval_trigger_iterative(
    void*            root_trig,
    void*            scope,
    int8_t*          scope_valid_cache,
    S4AiThreadStats* ts,
    bool             is_direct_base_call) noexcept
{
    struct TrigFrame {
        enum : uint8_t { kAnd = 0u, kOr = 1u, kScriptedBool = 2u };
        uint8_t      kind;
        uint8_t      expected_bool;
        int32_t      next_idx;
        int32_t      count;
        void* const* children;
    };

    TrigFrame frames[kMaxTrigStackDepth];
    int32_t   sp               = 0;
    void*     cur              = root_trig;
    bool      have_result      = false;
    bool      direct_base_call = is_direct_base_call;
    uint8_t   cur_res          = 0u;

    for (;;) {
        while (!have_result) {
            const bool is_base = direct_base_call;
            direct_base_call   = false;

            if (cur == nullptr || (reinterpret_cast<uintptr_t>(cur) & 7u) != 0u) {
                cur_res = 0u;
                have_result = true;
                break;
            }
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(cur);
            if ((vt & 7u) != 0u ||
                (g_s4a.rdata_lo != 0u && (vt < g_s4a.rdata_lo || vt + 24u * sizeof(uintptr_t) > g_s4a.rdata_hi)))
            {
                cur_res = 0u;
                have_result = true;
                break;
            }
            const TrigVtableEntry* const e = trig_vt_lookup(vt);
            if (e == nullptr) {
                ++ts->trig_table_misses;
                if (is_base) {
                    // Direct non-virtual base-class call to CTrigger::Evaluate (e.g.
                    // CScopeTrigger::Evaluate 0x01aff860 calling base 0x003dc8a0):
                    // MUST call orig_trigger_eval, NEVER vt[2] (which would infinitely recurse)!
                    cur_res = g_s4a.orig_trigger_eval(cur, scope);
                } else {
                    const uintptr_t slot2 = reinterpret_cast<const uintptr_t*>(vt)[2];
                    if (slot2 == g_s4a.va_trigger_eval) {
                        cur_res = g_s4a.orig_trigger_eval(cur, scope);
                    } else {
                        cur_res = reinterpret_cast<TriggerEvalFn>(slot2)(cur, scope);
                    }
                }
                have_result = true;
                break;
            }

            if (e->mask != 0u) {
                const uint64_t scope_bits = *reinterpret_cast<const uint64_t*>(
                    static_cast<const uint8_t*>(scope) + s4_ai_rva::kScopeTypeMaskOff);
                if ((scope_bits & e->mask) == 0u || !check_scope_valid_cached(scope, scope_valid_cache)) {
                    ++ts->trig_scope_fallbacks;
                    cur_res = g_s4a.orig_trigger_eval(cur, scope);
                    have_result = true;
                    break;
                }
            }

            ++ts->trig_nodes_fast;

            if (e->kind == kTrigKindLeaf) {
                cur_res = e->eval_fn(cur, scope);
                have_result = true;
                break;
            }

            if (e->kind == kTrigKindAnd) {
                const auto* const tb = static_cast<const uint8_t*>(cur);
                if (tb[s4_ai_rva::kTrigFlagByteOff] != 0u ||
                    *reinterpret_cast<void* const*>(tb + s4_ai_rva::kTrigExtraScopeOff) != nullptr)
                {
                    cur_res = g_s4a.orig_and_trigger_eval(cur, scope);
                    have_result = true;
                    break;
                }
                const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + s4_ai_rva::kTrigChildrenCntOff);
                if (cnt <= 0) {
                    cur_res = 1u;
                    have_result = true;
                    break;
                }
                void* const* const kids = *reinterpret_cast<void* const* const*>(tb + s4_ai_rva::kTrigChildrenDataOff);
                if (cnt == 1) {
                    cur = kids[0];
                    continue;
                }
                if (sp >= kMaxTrigStackDepth) {
                    cur_res = g_s4a.orig_and_trigger_eval(cur, scope);
                    have_result = true;
                    break;
                }
                frames[sp++] = { TrigFrame::kAnd, 0u, 1, cnt, kids };
                cur = kids[0];
                continue;
            }

            if (e->kind == kTrigKindOr) {
                const auto* const tb = static_cast<const uint8_t*>(cur);
                const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + s4_ai_rva::kTrigChildrenCntOff);
                if (cnt <= 0) {
                    cur_res = 0u;
                    have_result = true;
                    break;
                }
                void* const* const kids = *reinterpret_cast<void* const* const*>(tb + s4_ai_rva::kTrigChildrenDataOff);
                if (cnt == 1) {
                    cur = kids[0];
                    continue;
                }
                if (sp >= kMaxTrigStackDepth) {
                    cur_res = g_s4a.orig_or_trigger_eval(cur, scope);
                    have_result = true;
                    break;
                }
                frames[sp++] = { TrigFrame::kOr, 0u, 1, cnt, kids };
                cur = kids[0];
                continue;
            }

            // kTrigKindScripted (0x01b02060)
            const auto* const tb = static_cast<const uint8_t*>(cur);
            void* const inner = *reinterpret_cast<void* const*>(tb + s4_ai_rva::kTrigScriptedInnerOff);
            if (inner == nullptr) {
                cur_res = 0u;
                have_result = true;
                break;
            }
            const uint8_t mode = tb[s4_ai_rva::kTrigScriptedModeOff];
            if (mode == 1u) {
                if (sp >= kMaxTrigStackDepth) {
                    cur_res = e->eval_fn(cur, scope);
                    have_result = true;
                    break;
                }
                frames[sp++] = { TrigFrame::kScriptedBool, tb[s4_ai_rva::kTrigScriptedExpectOff], 0, 0, nullptr };
                cur = inner;
                continue;
            }
            if (mode == 0u) {
                cur_res = e->eval_fn(cur, scope);
                have_result = true;
                break;
            }
            // mode > 1: exact tail-call to inner->vt[+0x10](inner, scope)
            cur = inner;
        }

        // Propagate result up active iterative frames
        while (have_result) {
            if (sp == 0) {
                return (cur_res != 0u) ? 1u : 0u;
            }
            TrigFrame& top = frames[sp - 1];
            if (top.kind == TrigFrame::kAnd) {
                if (cur_res == 0u) {
                    --sp;
                    cur_res = 0u;
                } else if (top.next_idx < top.count) {
                    cur = top.children[top.next_idx++];
                    have_result = false;
                } else {
                    --sp;
                    cur_res = 1u;
                }
            } else if (top.kind == TrigFrame::kOr) {
                if (cur_res != 0u) {
                    --sp;
                    cur_res = 1u;
                } else if (top.next_idx < top.count) {
                    cur = top.children[top.next_idx++];
                    have_result = false;
                } else {
                    --sp;
                    cur_res = 0u;
                }
            } else {
                const uint8_t b = (cur_res != 0u) ? 1u : 0u;
                cur_res = (b == top.expected_bool) ? 1u : 0u;
                --sp;
            }
        }
    }
}

uint8_t __fastcall detour_trigger_evaluate(void* trig, void* scope) {
    if (*reinterpret_cast<const volatile uint8_t*>(g_s4a.exe_base + s4_ai_rva::kScriptProfilerFlag) != 0u ||
        !trig || !scope)
    {
        return g_s4a.orig_trigger_eval(trig, scope);
    }

    S4AiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_thread_stats(&slot);
    ++ts->trig_eval_calls;

    int8_t scope_valid = -1;
    const bool do_verify = (slot != nullptr && slot->trig_verify_depth == 0u && should_verify_sample(slot));
    if (do_verify) ++slot->trig_verify_depth;
    const uint8_t fast_res = eval_trigger_iterative(trig, scope, &scope_valid, ts, true);

    if (do_verify) {
        const uint8_t van_res = g_s4a.orig_trigger_eval(trig, scope);
        --slot->trig_verify_depth;
        ++ts->verify_checks;
        if ((fast_res != 0u) != (van_res != 0u)) {
            ++ts->verify_mismatches;
            if (g_s4a.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4a_logf("OPT_S4_AI VERIFY MISMATCH [S4A6a TriggerEval]: fast=%u van=%u vt=0x%llx",
                         fast_res, van_res, static_cast<unsigned long long>(*reinterpret_cast<const uintptr_t*>(trig)));
            }
        }
        return van_res;
    }
    return fast_res;
}

uint8_t __fastcall detour_and_trigger_eval(void* trig, void* scope) {
    if (*reinterpret_cast<const volatile uint8_t*>(g_s4a.exe_base + s4_ai_rva::kScriptProfilerFlag) != 0u ||
        !trig || !scope)
    {
        return g_s4a.orig_and_trigger_eval(trig, scope);
    }

    const auto* const tb = static_cast<const uint8_t*>(trig);
    if (tb[s4_ai_rva::kTrigFlagByteOff] != 0u ||
        *reinterpret_cast<void* const*>(tb + s4_ai_rva::kTrigExtraScopeOff) != nullptr)
    {
        return g_s4a.orig_and_trigger_eval(trig, scope);
    }

    S4AiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_thread_stats(&slot);
    ++ts->trig_and_calls;

    const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + s4_ai_rva::kTrigChildrenCntOff);
    if (cnt <= 0) return 1u;

    void* const* const kids = *reinterpret_cast<void* const* const*>(tb + s4_ai_rva::kTrigChildrenDataOff);
    int8_t scope_valid = -1;
    const bool do_verify = (slot != nullptr && slot->trig_verify_depth == 0u && should_verify_sample(slot));
    if (do_verify) ++slot->trig_verify_depth;
    uint8_t fast_res = 1u;
    for (int32_t i = 0; i < cnt; ++i) {
        if (eval_trigger_iterative(kids[i], scope, &scope_valid, ts, false) == 0u) {
            fast_res = 0u;
            break;
        }
    }

    if (do_verify) {
        const uint8_t van_res = g_s4a.orig_and_trigger_eval(trig, scope);
        --slot->trig_verify_depth;
        ++ts->verify_checks;
        if ((fast_res != 0u) != (van_res != 0u)) {
            ++ts->verify_mismatches;
            if (g_s4a.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4a_logf("OPT_S4_AI VERIFY MISMATCH [S4A6b AndTrigger]: fast=%u van=%u cnt=%d",
                         fast_res, van_res, cnt);
            }
        }
        return van_res;
    }
    return fast_res;
}

uint8_t __fastcall detour_or_trigger_eval(void* trig, void* scope) {
    if (*reinterpret_cast<const volatile uint8_t*>(g_s4a.exe_base + s4_ai_rva::kScriptProfilerFlag) != 0u ||
        !trig || !scope)
    {
        return g_s4a.orig_or_trigger_eval(trig, scope);
    }

    S4AiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_thread_stats(&slot);
    ++ts->trig_or_calls;

    const auto* const tb = static_cast<const uint8_t*>(trig);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + s4_ai_rva::kTrigChildrenCntOff);
    if (cnt <= 0) return 0u;

    void* const* const kids = *reinterpret_cast<void* const* const*>(tb + s4_ai_rva::kTrigChildrenDataOff);
    int8_t scope_valid = -1;
    const bool do_verify = (slot != nullptr && slot->trig_verify_depth == 0u && should_verify_sample(slot));
    if (do_verify) ++slot->trig_verify_depth;
    uint8_t fast_res = 0u;
    for (int32_t i = 0; i < cnt; ++i) {
        if (eval_trigger_iterative(kids[i], scope, &scope_valid, ts, false) != 0u) {
            fast_res = 1u;
            break;
        }
    }

    if (do_verify) {
        const uint8_t van_res = g_s4a.orig_or_trigger_eval(trig, scope);
        --slot->trig_verify_depth;
        ++ts->verify_checks;
        if ((fast_res != 0u) != (van_res != 0u)) {
            ++ts->verify_mismatches;
            if (g_s4a.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s4a_logf("OPT_S4_AI VERIFY MISMATCH [S4A6c OrTrigger]: fast=%u van=%u cnt=%d",
                         fast_res, van_res, cnt);
            }
        }
        return van_res;
    }
    return fast_res;
}

} // namespace

// ============================================================================
// Pure Exported Core Implementations (shared directly with test_s4_ai.cpp)
// ============================================================================

#include "kernels/s4_ai_kernel.inl"

bool s4_ai_run_trigger_dispatch_selftest() {
    // Save & restore trigger table / trampolines cleanly (only for standalone offline test!)
    struct MockScope {
        void* const* vt;
        uint64_t     type_mask;
        uint8_t      valid_flag;
        int          valid_calls;
    };
    struct MockTrig {
        void* const* vt;
        uint8_t      flag8;
        uint8_t      pad0[39];
        void*        extra_scope_30;
        uint8_t      pad1[72];
        void* const* children_80;
        uint32_t     pad2;
        int32_t      count_8c;
        uint8_t      pad3[64];
        void*        scripted_inner_d0;
        uint8_t      pad4[8];
        uint8_t      scripted_expect_e0;
        uint8_t      pad5[7];
        uint8_t      scripted_mode_e8;
        uint8_t      leaf_ret;
        int          leaf_calls;
    };
    static_assert(offsetof(MockTrig, flag8) == s4_ai_rva::kTrigFlagByteOff, "flag8 off");
    static_assert(offsetof(MockTrig, extra_scope_30) == s4_ai_rva::kTrigExtraScopeOff, "extra_scope off");
    static_assert(offsetof(MockTrig, children_80) == s4_ai_rva::kTrigChildrenDataOff, "children off");
    static_assert(offsetof(MockTrig, count_8c) == s4_ai_rva::kTrigChildrenCntOff, "count off");
    static_assert(offsetof(MockTrig, scripted_inner_d0) == s4_ai_rva::kTrigScriptedInnerOff, "inner off");
    static_assert(offsetof(MockTrig, scripted_expect_e0) == s4_ai_rva::kTrigScriptedExpectOff, "expect off");
    static_assert(offsetof(MockTrig, scripted_mode_e8) == s4_ai_rva::kTrigScriptedModeOff, "mode off");

    struct TestCtx {
        int              scope_override_calls = 0;
        int              orig_base_calls      = 0;
        S4AiThreadStats* ts                   = nullptr;
    };
    static TestCtx* s_ctx = nullptr;
    S4AiThreadStats local_ts{};
    TestCtx ctx{ 0, 0, &local_ts };
    s_ctx = &ctx;

    auto scope_is_valid = [](void* sc) -> uint8_t {
        auto* ms = static_cast<MockScope*>(sc);
        ++ms->valid_calls;
        return ms->valid_flag;
    };
    auto leaf_eval_impl = [](void* t, void* /*sc*/) -> uint8_t {
        auto* mt = static_cast<MockTrig*>(t);
        ++mt->leaf_calls;
        return mt->leaf_ret;
    };
    auto orig_base_eval = [](void* t, void* sc) -> uint8_t {
        ++s_ctx->orig_base_calls;
        auto* mt = static_cast<MockTrig*>(t);
        // Vanilla CTrigger::Evaluate calls vt[3] (EvalImpl) -> for CScopeTrigger, evaluate children via AND!
        int8_t sv = -1;
        for (int32_t i = 0; i < mt->count_8c; ++i) {
            if (eval_trigger_iterative(mt->children_80[i], sc, &sv, s_ctx->ts, false) == 0u) return 0u;
        }
        return 1u;
    };
    auto mock_scope_trig_eval = [](void* t, void* sc) -> uint8_t {
        // Exact reproduction of 0x01aff860 (CScopeTrigger::Evaluate):
        // overrides vt[2], switches scope, then calls base 0x003dc8a0 (is_direct_base_call=true)!
        ++s_ctx->scope_override_calls;
        if (s_ctx->scope_override_calls > 10) return 0u; // guard against infinite recursion
        int8_t sv = -1;
        return eval_trigger_iterative(t, sc, &sv, s_ctx->ts, true);
    };

    void* scope_vt[8]{};
    scope_vt[7] = reinterpret_cast<void*>(static_cast<uint8_t (__fastcall*)(void*)>(scope_is_valid));
    MockScope sc{ scope_vt, 0x04ULL, 1u, 0 };

    // Build mock vtables (And, Or, Scripted, Leaf in trig_table; ScopeTrigger NOT in trig_table!)
    void* vt_and[24]{};
    void* vt_or[24]{};
    void* vt_scr[24]{};
    void* vt_leaf[24]{};
    void* vt_scope_trig[24]{};
    vt_scope_trig[2] = reinterpret_cast<void*>(static_cast<TriggerEvalFn>(mock_scope_trig_eval));

    const auto saved_orig_eval = g_s4a.orig_trigger_eval;
    const auto saved_va_eval   = g_s4a.va_trigger_eval;
    std::vector<TrigVtableEntry> saved_tbl(g_s4a.trig_table, g_s4a.trig_table + kTrigTableSize);

    std::memset(g_s4a.trig_table, 0, sizeof(g_s4a.trig_table));
    g_s4a.orig_trigger_eval = orig_base_eval;
    g_s4a.va_trigger_eval   = 0x11111111ULL;
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_and),  0ULL,    nullptr,        kTrigKindAnd);
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_or),   0ULL,    nullptr,        kTrigKindOr);
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_scr),  0ULL,    nullptr,        kTrigKindScripted);
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_leaf), 0x04ULL, leaf_eval_impl, kTrigKindLeaf);

    MockTrig leaf_t1{}; leaf_t1.vt = vt_leaf; leaf_t1.leaf_ret = 1u;
    MockTrig leaf_t2{}; leaf_t2.vt = vt_leaf; leaf_t2.leaf_ret = 1u;
    MockTrig leaf_f1{}; leaf_f1.vt = vt_leaf; leaf_f1.leaf_ret = 0u;
    MockTrig leaf_unreached{}; leaf_unreached.vt = vt_leaf; leaf_unreached.leaf_ret = 1u;

    // ScopeTrigger (NOT in table) wrapping [leaf_t1, leaf_t2]
    void* scope_kids[2] = { &leaf_t1, &leaf_t2 };
    MockTrig scope_trig{}; scope_trig.vt = vt_scope_trig; scope_trig.children_80 = scope_kids; scope_trig.count_8c = 2;

    // Scripted(mode=1, expect=0) wrapping leaf_f1 -> evaluates to (0 == 0) == 1
    MockTrig scr_not{}; scr_not.vt = vt_scr; scr_not.scripted_inner_d0 = &leaf_f1; scr_not.scripted_expect_e0 = 0u; scr_not.scripted_mode_e8 = 1u;

    // OR([scr_not (true), leaf_unreached]) -> short-circuits!
    void* or_kids[2] = { &scr_not, &leaf_unreached };
    MockTrig or_trig{}; or_trig.vt = vt_or; or_trig.children_80 = or_kids; or_trig.count_8c = 2;

    // Root AND([scope_trig, or_trig])
    void* root_kids[2] = { &scope_trig, &or_trig };
    MockTrig root_and{}; root_and.vt = vt_and; root_and.children_80 = root_kids; root_and.count_8c = 2;

    int8_t sv = -1;
    const uint8_t res = eval_trigger_iterative(&root_and, &sc, &sv, ctx.ts, true);

    // Issue #2 null / freed-vtable child safety tests (eval_trigger_iterative + hk_composite_check_synchronized)
    void* broken_kids[3] = { &leaf_t1, nullptr, nullptr };
    MockTrig freed_child{}; freed_child.vt = nullptr; // simulates mi_free overwriting [child+0] = 0
    broken_kids[2] = &freed_child;
    MockTrig broken_and{}; broken_and.vt = vt_and; broken_and.children_80 = broken_kids; broken_and.count_8c = 3;
    int8_t sv2 = -1;
    const uint8_t broken_res = eval_trigger_iterative(&broken_and, &sc, &sv2, ctx.ts, true);

    // Verify hk_composite_check_synchronized compacts out nullptr & mi_free-zeroed children in-place
    // while PRESERVING nested composite children whose vt[25] was patched to &hk_composite_check_synchronized
    // (outside [text_lo, text_hi) of stellaris.exe)!
    const uintptr_t saved_text_lo  = g_s4a.text_lo;
    const uintptr_t saved_text_hi  = g_s4a.text_hi;
    const uintptr_t saved_rdata_lo = g_s4a.rdata_lo;
    const uintptr_t saved_rdata_hi = g_s4a.rdata_hi;
    const uintptr_t saved_va_chk   = g_s4a.va_trigger_chk_scope;

    auto stub_sync_true = [](void*) -> uint8_t { return 1u; };
    const uintptr_t fn_eval_va = reinterpret_cast<uintptr_t>(static_cast<TriggerEvalFn>(leaf_eval_impl));
    const uintptr_t fn_sync_va = reinterpret_cast<uintptr_t>(static_cast<uint8_t (__fastcall*)(void*)>(stub_sync_true));
    const uintptr_t lo_fn = (fn_eval_va < fn_sync_va) ? fn_eval_va : fn_sync_va;
    const uintptr_t hi_fn = (fn_eval_va > fn_sync_va) ? fn_eval_va : fn_sync_va;

    void* vt_comp_leaf[26]{};
    vt_comp_leaf[2]  = reinterpret_cast<void*>(0x11111111ULL);
    vt_comp_leaf[3]  = reinterpret_cast<void*>(fn_eval_va);
    vt_comp_leaf[14] = reinterpret_cast<void*>(fn_sync_va);
    vt_comp_leaf[24] = reinterpret_cast<void*>(fn_sync_va);
    vt_comp_leaf[25] = reinterpret_cast<void*>(fn_sync_va);

    void* vt_comp_patched[26]{};
    std::memcpy(vt_comp_patched, vt_comp_leaf, sizeof(vt_comp_leaf));
    vt_comp_patched[25] = reinterpret_cast<void*>(&hk_composite_check_synchronized);

    // Choose a fake [text_lo, text_hi) around [lo_fn, hi_fn+16) that EXCLUDES &hk_composite_check_synchronized!
    const uintptr_t guard_va = reinterpret_cast<uintptr_t>(&hk_composite_check_synchronized);
    uintptr_t fake_text_lo = lo_fn;
    uintptr_t fake_text_hi = hi_fn + 16u;
    if (guard_va >= fake_text_lo && guard_va < fake_text_hi) {
        // Guaranteed impossible unless compiler merged identical lambdas across guard_va, handle cleanly:
        fake_text_lo = fn_eval_va;
        fake_text_hi = fn_eval_va + 8u;
        vt_comp_leaf[25] = reinterpret_cast<void*>(fn_eval_va);
    }

    g_s4a.text_lo              = fake_text_lo;
    g_s4a.text_hi              = fake_text_hi;
    g_s4a.rdata_lo             = 0u;
    g_s4a.rdata_hi             = 0u;
    g_s4a.va_trigger_chk_scope = 0x22222222ULL;

    MockTrig sync_live{}; sync_live.vt = vt_comp_leaf;
    void* nested_kids[1] = { &sync_live };
    MockTrig sync_nested_comp{}; sync_nested_comp.vt = vt_comp_patched; sync_nested_comp.children_80 = nested_kids; sync_nested_comp.count_8c = 1;
    void* sync_kids[4] = { nullptr, &freed_child, &sync_nested_comp, &sync_live };
    MockTrig sync_parent{}; sync_parent.vt = vt_comp_patched; sync_parent.children_80 = sync_kids; sync_parent.count_8c = 4;
    const uint8_t sync_ok = hk_composite_check_synchronized(&sync_parent);

    // Restore global state
    std::memcpy(g_s4a.trig_table, saved_tbl.data(), sizeof(g_s4a.trig_table));
    g_s4a.orig_trigger_eval    = saved_orig_eval;
    g_s4a.va_trigger_eval      = saved_va_eval;
    g_s4a.va_trigger_chk_scope = saved_va_chk;
    g_s4a.text_lo              = saved_text_lo;
    g_s4a.text_hi              = saved_text_hi;
    g_s4a.rdata_lo             = saved_rdata_lo;
    g_s4a.rdata_hi             = saved_rdata_hi;
    s_ctx = nullptr;

    return res == 1u &&
           broken_res == 0u &&
           sync_ok == 1u &&
           sync_parent.count_8c == 2 &&
           sync_kids[0] == &sync_nested_comp &&
           sync_kids[1] == &sync_live &&
           ctx.scope_override_calls == 1 &&
           ctx.orig_base_calls == 1 &&
           leaf_t1.leaf_calls == 2 &&
           leaf_t2.leaf_calls == 1 &&
           leaf_f1.leaf_calls == 1 &&
           leaf_unreached.leaf_calls == 0 &&
           sc.valid_calls <= 3; // cached per-scope call (once in root, once inside scope_trig)
}

void s4_ai_get_sum_country_patch(
    const uint8_t** out_expected,
    const uint8_t** out_patch,
    size_t*         out_len) noexcept
{
    if (out_expected) *out_expected = kSigSumCountryLoopPatch;
    if (out_patch)    *out_patch    = kPatchSumCountryZeroSkip;
    if (out_len)      *out_len      = sizeof(kPatchSumCountryZeroSkip);
}

size_t get_s4_ai_verify_table(const S4AiVerifyEntry** out_entries) {
    if (out_entries) *out_entries = kS4AiVerifyTable;
    return sizeof(kS4AiVerifyTable) / sizeof(kS4AiVerifyTable[0]);
}

S4AiStatsSnapshot get_opt_s4_ai_stats() {
    S4AiStatsSnapshot s{};
    s.enabled              = g_s4a.enabled;
    s.installed            = g_s4a.installed;
    s.has_avx2             = g_s4a.has_avx2;
    s.verify_every         = g_s4a.verify_every;
    s.hooks_ok             = g_s4a.hooks_ok;
    s.hooks_failed         = g_s4a.hooks_failed;
    s.trig_vtables_indexed = g_s4a.trig_vtables_indexed;
    s.trig_vtables_and     = g_s4a.trig_vtables_and;
    s.trig_vtables_or      = g_s4a.trig_vtables_or;
    s.trig_vtables_scripted= g_s4a.trig_vtables_scripted;
    s.trig_vtables_leaf    = g_s4a.trig_vtables_leaf;

    auto accum = [&](const S4AiThreadStats& ts) {
        s.sentinel_calls         += ts.sentinel_calls;
        s.sentinel_fast_pops     += ts.sentinel_fast_pops;
        s.sentinel_spin_waits    += ts.sentinel_spin_waits;
        s.sentinel_spin_catches  += ts.sentinel_spin_catches;
        s.sentinel_sleeps        += ts.sentinel_sleeps;

        s.safepath_calls         += ts.safepath_calls;
        s.safepath_cache_hits    += ts.safepath_cache_hits;
        s.safepath_resumed       += ts.safepath_resumed;
        s.safepath_fresh         += ts.safepath_fresh;
        s.safepath_fallbacks     += ts.safepath_fallbacks;
        s.bypass_canuse_calls    += ts.bypass_canuse_calls;
        s.bypass_canuse_hits     += ts.bypass_canuse_hits;

        s.fleetpath_calls        += ts.fleetpath_calls;
        s.fleetpath_cache_hits   += ts.fleetpath_cache_hits;
        s.fleetpath_resumed      += ts.fleetpath_resumed;
        s.fleetpath_fresh        += ts.fleetpath_fresh;
        s.fleetpath_fallbacks    += ts.fleetpath_fallbacks;

        s.fleetsort_calls        += ts.fleetsort_calls;
        s.fleetsort_items        += ts.fleetsort_items;
        s.fleetsort_dist_evals   += ts.fleetsort_dist_evals;
        s.fleetsort_dist_deduped += ts.fleetsort_dist_deduped;

        s.jobslots_calls         += ts.jobslots_calls;
        s.jobslots_hash_hits     += ts.jobslots_hash_hits;
        s.jobslots_hash_builds   += ts.jobslots_hash_builds;
        s.jobslots_scan_fast     += ts.jobslots_scan_fast;
        s.jobslots_invalid       += ts.jobslots_invalid;
        s.avail_passes           += ts.avail_passes;

        s.trig_eval_calls        += ts.trig_eval_calls;
        s.trig_and_calls         += ts.trig_and_calls;
        s.trig_or_calls          += ts.trig_or_calls;
        s.trig_nodes_fast        += ts.trig_nodes_fast;
        s.trig_table_misses      += ts.trig_table_misses;
        s.trig_scope_fallbacks   += ts.trig_scope_fallbacks;

        s.verify_checks          += ts.verify_checks;
        s.verify_mismatches      += ts.verify_mismatches;
    };

    const uint32_t cnt = g_s4a.slot_count.load(std::memory_order_acquire);
    const uint32_t lim = (cnt < kMaxS4AiThreads) ? cnt : kMaxS4AiThreads;
    for (uint32_t i = 0u; i < lim; ++i) {
        const S4AiThreadSlot* const slot = g_s4a.slots[i].load(std::memory_order_acquire);
        if (slot) accum(slot->stats);
    }
    accum(g_s4a.overflow_stats);
    return s;
}

// ============================================================================
// Standard Stage 4 MtModule Lifecycle Entry Points
// ============================================================================

OptModuleResult init_opt_s4_ai(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "opt_s4_ai";

    const bool master = mts_env_bool(L"MTS_OPT_S4_AI", false);
    const bool uaf_guard_only = !master &&
                                mts_env_bool(L"MTS_OPT_ALLOCATOR", false) &&
                                mts_env_bool(L"MTS_OPT_TRIGGER_UAF_GUARD", true);
    if (!master && !uaf_guard_only) {
        g_s4a.enabled   = false;
        g_s4a.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S4_AI=0)");
        return res;
    }

    if (uaf_guard_only) {
        g_s4a.exe_base         = ctx.exe_base;
        g_s4a.log_fn           = ctx.log_fn;
        g_s4a.enabled          = true;
        g_s4a.enable_uaf_guard = true;
        build_trigger_vtable_index(ctx.exe_base);
        install_composite_check_sync_guard();
        g_s4a.installed  = (g_s4a.check_sync_vt_patched > 0u);
        res.enabled      = true;
        res.installed    = g_s4a.installed;
        res.hooks_ok     = g_s4a.check_sync_vt_patched > 0u ? 1u : 0u;
        res.hooks_failed = 0u;
        std::snprintf(res.summary, sizeof(res.summary),
                      "S4A=0 uaf_guard=1(vt25=%u)", g_s4a.check_sync_vt_patched);
        return res;
    }

    g_s4a.exe_base         = ctx.exe_base;
    g_s4a.log_fn           = ctx.log_fn;
    g_s4a.enabled          = true;
    g_s4a.has_avx2         = s4_ai_cpu_supports_avx2();
    g_s4a.hooks_ok         = 0;
    g_s4a.hooks_failed     = 0;

    g_s4a.enable_sentinel  = mts_env_bool(L"MTS_OPT_S4_AI_SENTINEL",  true);
    g_s4a.enable_safepath  = mts_env_bool(L"MTS_OPT_S4_AI_SAFEPATH",  true);
    g_s4a.enable_fleetpath = mts_env_bool(L"MTS_OPT_S4_AI_FLEETPATH", true);
    g_s4a.enable_fleetsort = mts_env_bool(L"MTS_OPT_S4_AI_FLEETSORT", true);
    g_s4a.enable_monthly   = mts_env_bool(L"MTS_OPT_S4_AI_MONTHLY",   true);
    g_s4a.enable_trigger   = mts_env_bool(L"MTS_OPT_S4_AI_TRIGGER",   true);
    g_s4a.enable_uaf_guard = mts_env_bool(L"MTS_OPT_TRIGGER_UAF_GUARD", true);

    wchar_t ver_buf[32]{};
    const DWORD ver_len = GetEnvironmentVariableW(L"MTS_S4_AI_VERIFY", ver_buf, 32u);
    if (ver_len > 0u && ver_len < 32u &&
        (_wcsicmp(ver_buf, L"all") == 0 || _wcsicmp(ver_buf, L"true") == 0 ||
         _wcsicmp(ver_buf, L"yes") == 0 || _wcsicmp(ver_buf, L"on") == 0))
    {
        g_s4a.verify_every = 1u;
    } else {
        const int ver_int = mts_env_int(L"MTS_S4_AI_VERIFY", 0);
        g_s4a.verify_every = (ver_int > 0) ? static_cast<uint32_t>(ver_int) : 0u;
    }

    // Allocate Win32 TLS slot + probe direct TEB read
    if (g_s4a.tls_index == TLS_OUT_OF_INDEXES) {
        g_s4a.tls_index = TlsAlloc();
        g_s4a.use_fast_teb_tls = probe_fast_teb_tls(g_s4a.tls_index);
    }

    // Resolve internal game helper pointers
    const uintptr_t base = ctx.exe_base;
    g_s4a.fn_priv_ring_pop        = reinterpret_cast<RingPopFn>(base + s4_ai_rva::kPrivRingPop);
    g_s4a.fn_shared_ring_pop      = reinterpret_cast<RingPopFn>(base + s4_ai_rva::kSharedRingPop);
    g_s4a.fn_wake_workers         = reinterpret_cast<WakeWorkersFn>(base + s4_ai_rva::kWakeWorkers);
    g_s4a.fn_sleep_slot_wait      = reinterpret_cast<SleepSlotWaitFn>(base + s4_ai_rva::kSleepSlotWait);
    g_s4a.fn_timer_sample         = reinterpret_cast<TimerSampleFn>(base + s4_ai_rva::kTimerSampleNow);
    g_s4a.fn_timer_accum          = reinterpret_cast<TimerAccumFn>(base + s4_ai_rva::kTimerAccumDestroy);

    g_s4a.fn_country_can_enter    = reinterpret_cast<CountryCanEnterSysFn>(base + s4_ai_rva::kCountryCanEnterSys);
    g_s4a.fn_ai_safe_pass_pred    = reinterpret_cast<AiSafePassPredFn>(base + s4_ai_rva::kAiSafePathPassPred);
    g_s4a.fn_ai_safe_edge_cost    = reinterpret_cast<AiSafeEdgeCostFn>(base + s4_ai_rva::kAiSafePathEdgeCost);
    g_s4a.fn_pdx_ptr_arr_insert   = reinterpret_cast<PdxPtrArrInsertFn>(base + s4_ai_rva::kPdxPtrArrayInsert);

    g_s4a.fn_fleet_hyper_allow    = reinterpret_cast<FleetHyperAllowFn>(base + s4_ai_rva::kFleetHyperlaneAllowed);
    g_s4a.fn_fleet_pass_std       = reinterpret_cast<FleetPassPredFn>(base + s4_ai_rva::kFleetPassPredStd);
    g_s4a.fn_fleet_pass_alt       = reinterpret_cast<FleetPassPredFn>(base + s4_ai_rva::kFleetPassPredAlt);
    g_s4a.fn_fleet_edge_cost      = reinterpret_cast<FleetEdgeCostFn>(base + s4_ai_rva::kFleetEdgeCost);
    g_s4a.fn_fleet_emit_list      = reinterpret_cast<FleetPathEmitListFn>(base + s4_ai_rva::kFleetPathEmitList);
    g_s4a.fn_country_hazard_check = reinterpret_cast<CountryHazardCheckFn>(base + s4_ai_rva::kCountryHazardCheck);

    g_s4a.fn_calc_sys_dist        = reinterpret_cast<CalcSystemDistFn>(base + s4_ai_rva::kCalcSystemDistance);

    // IMPORTANT: Build S4A6 trigger vtable index BEFORE installing any detours so .text/.rdata are untouched!
    if (g_s4a.enable_trigger || g_s4a.enable_uaf_guard) {
        build_trigger_vtable_index(base);
    }
    if (g_s4a.enable_uaf_guard) {
        install_composite_check_sync_guard();
    }

    auto install_detour_idx = [&](size_t idx, void* detour_fn, void** out_orig) -> bool {
        const S4AiVerifyEntry& e = kS4AiVerifyTable[idx];
        if (mts_install_detour(e.name, base + e.rva, detour_fn, out_orig, e.expected_bytes, e.len)) {
            ++g_s4a.hooks_ok;
            return true;
        }
        ++g_s4a.hooks_failed;
        return false;
    };

    // S4A1: WorkerPopOrWait Sentinel Spin-Backoff
    if (g_s4a.enable_sentinel) {
        install_detour_idx(0, reinterpret_cast<void*>(&detour_worker_pop_or_wait),
                           reinterpret_cast<void**>(&g_s4a.orig_worker_pop_or_wait));
    }

    // S4A2: AiFindSafePath + BypassCanCountryUse
    if (g_s4a.enable_safepath) {
        if (install_detour_idx(2, reinterpret_cast<void*>(&detour_bypass_can_country_use),
                               reinterpret_cast<void**>(&g_s4a.orig_bypass_can_use)))
        {
            install_detour_idx(1, reinterpret_cast<void*>(&detour_ai_find_safe_path),
                               reinterpret_cast<void**>(&g_s4a.orig_ai_find_safe_path));
        }
    }

    // S4A3: FleetFindPath Std + Alt (uses orig_bypass_can_use if S4A2b installed, else direct raw fn)
    if (g_s4a.enable_fleetpath) {
        if (!g_s4a.orig_bypass_can_use) {
            g_s4a.orig_bypass_can_use = reinterpret_cast<BypassCanUseFn>(base + s4_ai_rva::kBypassCanCountryUse);
        }
        install_detour_idx(3, reinterpret_cast<void*>(&detour_fleet_path_std),
                           reinterpret_cast<void**>(&g_s4a.orig_fleet_path_std));
        install_detour_idx(4, reinterpret_cast<void*>(&detour_fleet_path_alt),
                           reinterpret_cast<void**>(&g_s4a.orig_fleet_path_alt));
    }

    // S4A4: AI Fleet Sort Precompute (hook InsertSort first so verify path has orig_fleet_insert_sort!)
    if (g_s4a.enable_fleetsort) {
        if (install_detour_idx(6, reinterpret_cast<void*>(&detour_ai_fleet_insert_sort),
                               reinterpret_cast<void**>(&g_s4a.orig_fleet_insert_sort)))
        {
            install_detour_idx(5, reinterpret_cast<void*>(&detour_ai_fleet_stable_sort),
                               reinterpret_cast<void**>(&g_s4a.orig_fleet_stable_sort));
        }
    }

    // S4A5: Planet Available Job Slots + NPlanetJobs_AvailPass + SumCountry Zero-Skip Patch
    if (g_s4a.enable_monthly) {
        install_detour_idx(7, reinterpret_cast<void*>(&detour_planet_get_avail_job_slots),
                           reinterpret_cast<void**>(&g_s4a.orig_planet_avail_jobs));
        install_detour_idx(8, reinterpret_cast<void*>(&detour_nplanetjobs_avail_pass),
                           reinterpret_cast<void**>(&g_s4a.orig_nplanetjobs_avail));
        const S4AiVerifyEntry& pe = kS4AiVerifyTable[9];
        if (mts_apply_code_patch(pe.name, base + pe.rva, pe.expected_bytes,
                                 kPatchSumCountryZeroSkip, sizeof(kPatchSumCountryZeroSkip)))
        {
            ++g_s4a.hooks_ok;
        } else {
            ++g_s4a.hooks_failed;
        }
    }

    // S4A6: CTrigger Devirtualizer & Iterative AST Evaluator
    if (g_s4a.enable_trigger && g_s4a.trig_vtables_indexed > 0u) {
        // Install And/Or before TriggerEvaluate so orig_and / orig_or are valid immediately!
        const bool ok_and = install_detour_idx(11, reinterpret_cast<void*>(&detour_and_trigger_eval),
                                               reinterpret_cast<void**>(&g_s4a.orig_and_trigger_eval));
        const bool ok_or  = install_detour_idx(12, reinterpret_cast<void*>(&detour_or_trigger_eval),
                                               reinterpret_cast<void**>(&g_s4a.orig_or_trigger_eval));
        if (ok_and && ok_or) {
            install_detour_idx(10, reinterpret_cast<void*>(&detour_trigger_evaluate),
                               reinterpret_cast<void**>(&g_s4a.orig_trigger_eval));
        }
    }

    g_s4a.installed  = (g_s4a.hooks_ok > 0u);
    res.enabled      = true;
    res.installed    = g_s4a.installed;
    res.hooks_ok     = g_s4a.hooks_ok;
    res.hooks_failed = g_s4a.hooks_failed;

    std::snprintf(
        res.summary, sizeof(res.summary),
        "S4A1=%d S4A2=%d S4A3=%d S4A4=%d S4A5=%d(avx2=%d) S4A6=%d(vt=%u) ver=%u",
        g_s4a.enable_sentinel  ? 1 : 0,
        g_s4a.enable_safepath  ? 1 : 0,
        g_s4a.enable_fleetpath ? 1 : 0,
        g_s4a.enable_fleetsort ? 1 : 0,
        g_s4a.enable_monthly   ? 1 : 0,
        g_s4a.has_avx2         ? 1 : 0,
        g_s4a.enable_trigger   ? 1 : 0,
        g_s4a.trig_vtables_indexed,
        g_s4a.verify_every);
    return res;
}

void shutdown_opt_s4_ai(bool process_terminating) {
    if (!g_s4a.enabled) return;
    if (process_terminating) return;

    uninstall_composite_check_sync_guard();

    const uint32_t cnt = g_s4a.slot_count.load(std::memory_order_acquire);
    const uint32_t lim = (cnt < kMaxS4AiThreads) ? cnt : kMaxS4AiThreads;
    for (uint32_t i = 0u; i < lim; ++i) {
        S4AiThreadSlot* const slot = g_s4a.slots[i].exchange(nullptr, std::memory_order_acq_rel);
        if (slot) {
            if (slot->safepath_sc)  VirtualFree(slot->safepath_sc,  0, MEM_RELEASE);
            if (slot->fleetpath_sc) VirtualFree(slot->fleetpath_sc, 0, MEM_RELEASE);
            VirtualFree(slot, 0, MEM_RELEASE);
        }
    }
    g_s4a.slot_count.store(0u, std::memory_order_release);
    if (g_s4a.tls_index != TLS_OUT_OF_INDEXES) {
        TlsFree(g_s4a.tls_index);
        g_s4a.tls_index = TLS_OUT_OF_INDEXES;
        g_s4a.use_fast_teb_tls = false;
    }
}

void append_opt_s4_ai_json(char* buf, size_t buf_cap, size_t* pos) {
    const S4AiStatsSnapshot s = get_opt_s4_ai_stats();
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
        "\"has_avx2\": %s, "
        "\"verify_every\": %u, "
        "\"trig_vtables_indexed\": %u, "
        "\"trig_vtables_and\": %u, "
        "\"trig_vtables_or\": %u, "
        "\"trig_vtables_scripted\": %u, "
        "\"trig_vtables_leaf\": %u, "
        "\"sentinel_calls\": %llu, "
        "\"sentinel_fast_pops\": %llu, "
        "\"sentinel_spin_waits\": %llu, "
        "\"sentinel_spin_catches\": %llu, "
        "\"sentinel_sleeps\": %llu, "
        "\"safepath_calls\": %llu, "
        "\"safepath_cache_hits\": %llu, "
        "\"safepath_resumed\": %llu, "
        "\"safepath_fresh\": %llu, "
        "\"safepath_fallbacks\": %llu, "
        "\"bypass_canuse_calls\": %llu, "
        "\"bypass_canuse_hits\": %llu, "
        "\"fleetpath_calls\": %llu, "
        "\"fleetpath_cache_hits\": %llu, "
        "\"fleetpath_resumed\": %llu, "
        "\"fleetpath_fresh\": %llu, "
        "\"fleetpath_fallbacks\": %llu, "
        "\"fleetsort_calls\": %llu, "
        "\"fleetsort_items\": %llu, "
        "\"fleetsort_dist_evals\": %llu, "
        "\"fleetsort_dist_deduped\": %llu, "
        "\"jobslots_calls\": %llu, "
        "\"jobslots_hash_hits\": %llu, "
        "\"jobslots_hash_builds\": %llu, "
        "\"jobslots_scan_fast\": %llu, "
        "\"jobslots_invalid\": %llu, "
        "\"avail_passes\": %llu, "
        "\"trig_eval_calls\": %llu, "
        "\"trig_and_calls\": %llu, "
        "\"trig_or_calls\": %llu, "
        "\"trig_nodes_fast\": %llu, "
        "\"trig_table_misses\": %llu, "
        "\"trig_scope_fallbacks\": %llu, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.has_avx2 ? "true" : "false",
        s.verify_every,
        s.trig_vtables_indexed,
        s.trig_vtables_and,
        s.trig_vtables_or,
        s.trig_vtables_scripted,
        s.trig_vtables_leaf,
        static_cast<unsigned long long>(s.sentinel_calls),
        static_cast<unsigned long long>(s.sentinel_fast_pops),
        static_cast<unsigned long long>(s.sentinel_spin_waits),
        static_cast<unsigned long long>(s.sentinel_spin_catches),
        static_cast<unsigned long long>(s.sentinel_sleeps),
        static_cast<unsigned long long>(s.safepath_calls),
        static_cast<unsigned long long>(s.safepath_cache_hits),
        static_cast<unsigned long long>(s.safepath_resumed),
        static_cast<unsigned long long>(s.safepath_fresh),
        static_cast<unsigned long long>(s.safepath_fallbacks),
        static_cast<unsigned long long>(s.bypass_canuse_calls),
        static_cast<unsigned long long>(s.bypass_canuse_hits),
        static_cast<unsigned long long>(s.fleetpath_calls),
        static_cast<unsigned long long>(s.fleetpath_cache_hits),
        static_cast<unsigned long long>(s.fleetpath_resumed),
        static_cast<unsigned long long>(s.fleetpath_fresh),
        static_cast<unsigned long long>(s.fleetpath_fallbacks),
        static_cast<unsigned long long>(s.fleetsort_calls),
        static_cast<unsigned long long>(s.fleetsort_items),
        static_cast<unsigned long long>(s.fleetsort_dist_evals),
        static_cast<unsigned long long>(s.fleetsort_dist_deduped),
        static_cast<unsigned long long>(s.jobslots_calls),
        static_cast<unsigned long long>(s.jobslots_hash_hits),
        static_cast<unsigned long long>(s.jobslots_hash_builds),
        static_cast<unsigned long long>(s.jobslots_scan_fast),
        static_cast<unsigned long long>(s.jobslots_invalid),
        static_cast<unsigned long long>(s.avail_passes),
        static_cast<unsigned long long>(s.trig_eval_calls),
        static_cast<unsigned long long>(s.trig_and_calls),
        static_cast<unsigned long long>(s.trig_or_calls),
        static_cast<unsigned long long>(s.trig_nodes_fast),
        static_cast<unsigned long long>(s.trig_table_misses),
        static_cast<unsigned long long>(s.trig_scope_fallbacks),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts
