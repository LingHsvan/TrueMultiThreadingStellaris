#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_distmatrix.h"
#include "pal/pal_env.h"
#include "pal/pal_thread.h"

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <limits>
#include <new>
#include <thread>
#include <vector>

namespace mts {

namespace {

// ============================================================================
// Audited Hook Specification (verified against stellaris.exe v4.6.2 / 9281)
// ============================================================================
// 0x00b4fc70:
//   48 89 4C 24 08   mov  qword ptr [rsp + 8], rcx
//   55               push rbp
//   41 54            push r12
//   41 55            push r13
//   41 56            push r14
// Clean 12-byte instruction boundary, zero short branches, zero RIP-rel ops.
constexpr DistMatrixHookSpec kDistMatrixHookSpecs[] = {
    {
        "RecalcGalacticDistanceMatrix",
        0x00b4fc70u,
        {0x48, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56},
        12
    },
};
static_assert(kDistMatrixHookSpecs[0].rva == distmatrix_rva::kRecalcGalacticDistanceMatrix,
              "Hook spec RVA must match distmatrix_rva::kRecalcGalacticDistanceMatrix");

// Below 64 systems vanilla finishes in <1 ms; delegate cleanly to orig_fn.
constexpr int32_t kMinFastPathSystems = 64;
// Vanilla 0x00b50ac0 uses int16_t node IDs (0..32767); also keeps M*(M-1)/2 < INT32_MAX.
constexpr int32_t kMaxSafeSystems     = 32767;
// Upper bound on cumulative edge weight sum to guarantee zero int64 overflow during relaxation.
constexpr int64_t kMaxSafeTotalWeight = (std::numeric_limits<int64_t>::max)() / 4;

// Function pointer typedefs matching Stellaris x86-64 MSVC ABI
using RecalcDistMatrixFn       = void (__fastcall*)(void* self, const PdxArrayRaw<uint32_t>* system_ids);
using InitTriangularOffsetsFn  = uint32_t (__fastcall*)(int32_t num_nodes, PdxArrayRaw<uint32_t>* row_offsets);
using ResizeFillInt64Fn        = void (__fastcall*)(PdxArrayRaw<int64_t>* arr, int32_t new_size, const int64_t* fill_val);
using ResizeFillUint16Fn       = void (__fastcall*)(PdxArrayRaw<uint16_t>* arr, int32_t new_size, const uint16_t* fill_val);
using ReserveInt64Fn           = void (__fastcall*)(PdxArrayRaw<int64_t>* arr, int32_t min_cap);
using ComputeNearestBypassFn   = void (__fastcall*)(const PdxArrayRaw<void*>* systems,
                                                    const PdxTriangularMatrixRaw<int64_t>* dist_matrix,
                                                    int64_t* out_nearest_bypass);
using GalObjIsValidFn          = bool (__fastcall*)(void* obj);

// Module runtime state
struct DistMatrixState {
    bool             enabled          = false;
    bool             installed        = false;
    uint32_t         hooks_ok         = 0;
    uint32_t         hooks_failed     = 0;
    uintptr_t        exe_base         = 0;
    uint32_t         worker_threads   = 1;
    MtLogFn          log_fn           = nullptr;
    RecalcDistMatrixFn orig_recalc_fn = nullptr;

    // Telemetry (updated under single-threaded game call or atomically for concurrent JSON flush)
    std::atomic<uint64_t> calls{0};
    std::atomic<uint64_t> fast_calls{0};
    std::atomic<uint64_t> fallback_calls{0};
    std::atomic<uint64_t> total_us{0};
    std::atomic<uint64_t> last_us{0};
    std::atomic<uint32_t> last_num_systems{0};
    std::atomic<uint32_t> last_active_systems{0};
    std::atomic<uint32_t> last_num_edges{0};
    std::atomic<uint32_t> last_num_components{0};
    SRWLOCK               reason_lock = SRWLOCK_INIT;
    char                  last_fallback_reason[64] = {};

    // Shadow-verification state (MTS_DISTMATRIX_VERIFY: 0=off, 1=first, UINT64_MAX=all, N=first N)
    uint64_t              verify_limit = 0;
    std::atomic<uint64_t> verify_calls_started{0};
    std::atomic<uint64_t> verify_calls_completed{0};
    std::atomic<uint64_t> verify_total_pairs_checked{0};
    std::atomic<uint64_t> verify_total_bypass_checked{0};
    std::atomic<uint64_t> verify_dist_mismatches{0};
    std::atomic<uint64_t> verify_hop_mismatches{0};
    std::atomic<uint64_t> verify_bypass_mismatches{0};
    std::atomic<uint64_t> verify_size_mismatches{0};
    std::atomic<uint64_t> verify_row_offset_mismatches{0};
    std::atomic<uint64_t> verify_vanilla_total_us{0};
};

static DistMatrixState g_dm{};

inline void dm_logf(const char* fmt, ...) {
    if (!g_dm.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_dm.log_fn("%s", buf);
}

inline void set_fallback_reason(const char* reason) {
    AcquireSRWLockExclusive(&g_dm.reason_lock);
    std::snprintf(g_dm.last_fallback_reason, sizeof(g_dm.last_fallback_reason), "%s", reason ? reason : "");
    ReleaseSRWLockExclusive(&g_dm.reason_lock);
}

inline uint64_t qpc_now() {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return static_cast<uint64_t>(li.QuadPart);
}

inline uint64_t qpc_freq() {
    static const uint64_t freq = []() -> uint64_t {
        LARGE_INTEGER li{};
        QueryPerformanceFrequency(&li);
        return li.QuadPart > 0 ? static_cast<uint64_t>(li.QuadPart) : 10000000ULL;
    }();
    return freq;
}

// ============================================================================
// Exact Stellaris CEntityPool (0x0335a398) Lookup Helper
// ============================================================================
// Matches 0x00b4fdc0..0x00b4fe01 and 0x00b50f5b..0x00b50fa8 verbatim:
//   idx = handle & 0xFFFFFF
//   if (pool && idx < pool->capacity) {
//       obj = *(void**)(pool->slots + idx * 16 + 8);
//       if (obj && *(uint32_t*)(obj + 8) == handle) return obj;
//   }
//   return null_obj;
inline void* resolve_galactic_object(const uint8_t* pool, void* null_obj, uint32_t handle) {
    if (pool) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + distmatrix_rva::kPoolCapacityOffset);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + distmatrix_rva::kPoolSlotsOffset);
            if (slots) {
                void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj) {
                    const uint32_t obj_handle = *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + distmatrix_rva::kGalObjHandleOffset);
                    if (obj_handle == handle) {
                        return obj;
                    }
                }
            }
        }
    }
    return null_obj;
}

inline bool galactic_object_is_valid(void* obj) {
    if (!obj) return false;
    void** vtbl = *reinterpret_cast<void***>(obj);
    if (!vtbl || !vtbl[1]) return false;
    auto fn = reinterpret_cast<GalObjIsValidFn>(vtbl[1]);
    return fn(obj);
}

// ============================================================================
// Detour for 0x00b4fc70 (RecalcGalacticDistanceMatrix)
// ============================================================================
void __fastcall detour_recalc_galactic_distance_matrix(
    void*                        self_rcx,
    const PdxArrayRaw<uint32_t>* system_ids_rdx)
{
    const uint64_t t0 = qpc_now();
    g_dm.calls.fetch_add(1, std::memory_order_relaxed);

    auto invoke_fallback = [&](const char* reason) {
        g_dm.fallback_calls.fetch_add(1, std::memory_order_relaxed);
        set_fallback_reason(reason);
        dm_logf("DISTMATRIX fallback -> orig_fn (reason=%s)", reason);
        if (g_dm.orig_recalc_fn) {
            g_dm.orig_recalc_fn(self_rcx, system_ids_rdx);
        }
        const uint64_t dt_us = ((qpc_now() - t0) * 1000000ULL) / qpc_freq();
        g_dm.last_us.store(dt_us, std::memory_order_relaxed);
        g_dm.total_us.fetch_add(dt_us, std::memory_order_relaxed);
    };

    const uintptr_t base = g_dm.exe_base;
    if (!base || !system_ids_rdx || !system_ids_rdx->data || system_ids_rdx->size <= 0) {
        invoke_fallback("invalid_input_args");
        return;
    }

    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(base + distmatrix_rva::kGalacticObjectPoolPtr);
    void* null_obj      = *reinterpret_cast<void* const*>(base + distmatrix_rva::kNullGalacticObjectPtr);
    const uint8_t* gs   = *reinterpret_cast<const uint8_t* const*>(base + distmatrix_rva::kGameStatePtr);
    if (!pool || !null_obj || !gs) {
        invoke_fallback("null_global_singleton");
        return;
    }

    const uint8_t* gal_mgr = *reinterpret_cast<const uint8_t* const*>(gs + distmatrix_rva::kGameStateGalMgrOffset);
    if (!gal_mgr) {
        invoke_fallback("null_galactic_manager");
        return;
    }

    const int32_t max_id = *reinterpret_cast<const int32_t*>(pool + distmatrix_rva::kPoolMaxIdOffset);
    const int32_t M      = max_id + 1;
    if (M < kMinFastPathSystems) {
        invoke_fallback("below_threshold_systems");
        return;
    }
    if (M > kMaxSafeSystems) {
        invoke_fallback("exceeds_max_safe_systems");
        return;
    }

    const int32_t bypass_arr_sz =
        *reinterpret_cast<const int32_t*>(gal_mgr + distmatrix_rva::kGalMgrMaxIdOffset) + 1;
    if (bypass_arr_sz < M || bypass_arr_sz > kMaxSafeSystems) {
        invoke_fallback("bypass_array_size_mismatch");
        return;
    }

    // Step 1: Resolve valid CGalacticObject* pointers identically to 0x00b4fdad..0x00b4fe25
    std::vector<void*> systems(static_cast<size_t>(M), nullptr);
    const int32_t num_handles = system_ids_rdx->size;
    const uint32_t* handles   = system_ids_rdx->data;
    for (int32_t i = 0; i < num_handles; ++i) {
        void* obj = resolve_galactic_object(pool, null_obj, handles[i]);
        if (galactic_object_is_valid(obj)) {
            const uint32_t id = (*reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(obj) + distmatrix_rva::kGalObjHandleOffset)) & 0x00FFFFFFu;
            if (id < static_cast<uint32_t>(M)) {
                systems[id] = obj;
            }
        }
    }

    // Step 2: Build & validate flat CSR BEFORE mutating any Stellaris global arrays
    CsrGraph graph{};
    uint32_t active_systems = 0;
    const char* fail_reason = "unknown";
    if (!extract_and_validate_csr_from_pool(pool, null_obj, M, systems, &graph, &active_systems, &fail_reason)) {
        invoke_fallback(fail_reason);
        return;
    }

    // Step 3: Resize & sentinel-fill global dist_matrix (0x02a7da98) and hop_matrix (0x02a7dac8)
    // using Stellaris's own allocator helpers so ownership & destruction (0x02365730) are 100% native.
    auto* dist_mat = reinterpret_cast<PdxTriangularMatrixRaw<int64_t>*>(base + distmatrix_rva::kGlobalDistMatrix);
    auto* hop_mat  = reinterpret_cast<PdxTriangularMatrixRaw<uint16_t>*>(base + distmatrix_rva::kGlobalHopMatrix);

    const auto fn_init_offsets    = reinterpret_cast<InitTriangularOffsetsFn>(base + distmatrix_rva::kInitTriangularRowOffsets);
    const auto fn_resize_int64    = reinterpret_cast<ResizeFillInt64Fn>(base + distmatrix_rva::kResizeFillInt64Array);
    const auto fn_resize_uint16   = reinterpret_cast<ResizeFillUint16Fn>(base + distmatrix_rva::kResizeFillUint16Array);
    const auto fn_reserve_int64   = reinterpret_cast<ReserveInt64Fn>(base + distmatrix_rva::kReserveInt64Array);
    const auto fn_nearest_bypass  = reinterpret_cast<ComputeNearestBypassFn>(base + distmatrix_rva::kComputeNearestBypassDist);

    // Distance matrix init (matches 0x00b4fcaf..0x00b4fceb verbatim)
    dist_mat->values.size      = 0;
    dist_mat->row_offsets.size = 0;
    const uint32_t total_dist  = fn_init_offsets(M, &dist_mat->row_offsets);
    const int64_t  dist_sent   = distmatrix_rva::kUnreachableDist;
    fn_resize_int64(&dist_mat->values, static_cast<int32_t>(total_dist), &dist_sent);

    // Hop matrix init (matches 0x00b4fcf0..0x00b4fd2b verbatim)
    hop_mat->values.size       = 0;
    hop_mat->row_offsets.size  = 0;
    const uint32_t total_hops  = fn_init_offsets(M, &hop_mat->row_offsets);
    const uint16_t hop_sent    = distmatrix_rva::kUnreachableHops;
    fn_resize_uint16(&hop_mat->values, static_cast<int32_t>(total_hops), &hop_sent);

    // Step 4: Parallel Flat-CSR All-Pairs Shortest Path Solve
    CsrSolveMetrics metrics{};
    if (total_dist > 0 && dist_mat->values.data && hop_mat->values.data && dist_mat->row_offsets.data) {
        solve_apsp_csr_parallel(
            graph,
            dist_mat->row_offsets.data,
            dist_mat->values.data,
            hop_mat->values.data,
            g_dm.worker_threads,
            &metrics);
    }

    // Step 5: Compute nearest-bypass distance array (0x02a7da80) via Stellaris's own 0x00b50060
    // (matches 0x00b4ff07..0x00b4ff47 verbatim — O(M * num_bypasses), <1 ms).
    auto* nearest_bypass = reinterpret_cast<PdxArrayRaw<int64_t>*>(base + distmatrix_rva::kGlobalNearestBypassArr);
    if (bypass_arr_sz > nearest_bypass->size) {
        fn_reserve_int64(nearest_bypass, bypass_arr_sz);
    }
    nearest_bypass->size = bypass_arr_sz;

    PdxArrayRaw<void*> systems_view{};
    systems_view.vtable   = reinterpret_cast<void*>(base + distmatrix_rva::kPreallocPtrArrayVtable);
    systems_view.data     = systems.data();
    systems_view.capacity = M;
    systems_view.size     = M;
    fn_nearest_bypass(&systems_view, dist_mat, nearest_bypass->data);

    // Step 6: Record fast-path telemetry
    const uint64_t dt_us = ((qpc_now() - t0) * 1000000ULL) / qpc_freq();
    g_dm.fast_calls.fetch_add(1, std::memory_order_relaxed);
    g_dm.last_us.store(dt_us, std::memory_order_relaxed);
    g_dm.total_us.fetch_add(dt_us, std::memory_order_relaxed);
    g_dm.last_num_systems.store(static_cast<uint32_t>(M), std::memory_order_relaxed);
    g_dm.last_active_systems.store(active_systems, std::memory_order_relaxed);
    g_dm.last_num_edges.store(static_cast<uint32_t>(graph.edges.size()), std::memory_order_relaxed);
    g_dm.last_num_components.store(metrics.num_components, std::memory_order_relaxed);

    dm_logf("DISTMATRIX fast solve complete: M=%d active=%u directed_edges=%zu components=%u threads=%u time=%.2f ms",
            M,
            active_systems,
            graph.edges.size(),
            metrics.num_components,
            metrics.threads_used,
            static_cast<double>(dt_us) / 1000.0);

    // Step 7 (Optional): Live Byte-Exact Shadow Verification against vanilla orig_fn (0x00b4fc70).
    // Zero overhead when MTS_DISTMATRIX_VERIFY is unset/0 (g_dm.verify_limit == 0).
    if (g_dm.verify_limit > 0 && g_dm.orig_recalc_fn) {
        uint64_t prev_started = g_dm.verify_calls_started.load(std::memory_order_relaxed);
        bool should_verify = false;
        while (prev_started < g_dm.verify_limit) {
            if (g_dm.verify_calls_started.compare_exchange_weak(
                    prev_started, prev_started + 1ULL, std::memory_order_acq_rel, std::memory_order_relaxed)) {
                should_verify = true;
                break;
            }
        }

        if (should_verify) {
            const uint64_t verify_idx = prev_started + 1ULL;

            // Snapshot all 3 fast global output arrays + both triangular row-offset tables
            const int32_t f_doff_sz = dist_mat->row_offsets.size;
            const int32_t f_dval_sz = dist_mat->values.size;
            const int32_t f_hoff_sz = hop_mat->row_offsets.size;
            const int32_t f_hval_sz = hop_mat->values.size;
            const int32_t f_byp_sz  = nearest_bypass->size;

            std::vector<uint32_t> snap_dist_off(
                (f_doff_sz > 0 && dist_mat->row_offsets.data) ? dist_mat->row_offsets.data : nullptr,
                (f_doff_sz > 0 && dist_mat->row_offsets.data) ? (dist_mat->row_offsets.data + f_doff_sz) : nullptr);
            std::vector<int64_t> snap_dists(
                (f_dval_sz > 0 && dist_mat->values.data) ? dist_mat->values.data : nullptr,
                (f_dval_sz > 0 && dist_mat->values.data) ? (dist_mat->values.data + f_dval_sz) : nullptr);
            std::vector<uint32_t> snap_hop_off(
                (f_hoff_sz > 0 && hop_mat->row_offsets.data) ? hop_mat->row_offsets.data : nullptr,
                (f_hoff_sz > 0 && hop_mat->row_offsets.data) ? (hop_mat->row_offsets.data + f_hoff_sz) : nullptr);
            std::vector<uint16_t> snap_hops(
                (f_hval_sz > 0 && hop_mat->values.data) ? hop_mat->values.data : nullptr,
                (f_hval_sz > 0 && hop_mat->values.data) ? (hop_mat->values.data + f_hval_sz) : nullptr);
            std::vector<int64_t> snap_bypass(
                (f_byp_sz > 0 && nearest_bypass->data) ? nearest_bypass->data : nullptr,
                (f_byp_sz > 0 && nearest_bypass->data) ? (nearest_bypass->data + f_byp_sz) : nullptr);

            dm_logf("DISTMATRIX VERIFY #%llu: invoking vanilla orig_fn(0x00b4fc70) for byte-exact shadow check "
                    "(M=%d, pairs=%d, bypass=%d)...",
                    static_cast<unsigned long long>(verify_idx), M, f_dval_sz, f_byp_sz);

            const uint64_t tv0 = qpc_now();
            g_dm.orig_recalc_fn(self_rcx, system_ids_rdx);
            const uint64_t van_us = ((qpc_now() - tv0) * 1000000ULL) / qpc_freq();

            std::vector<DistMatrixMismatchSample> samples;
            const DistMatrixVerifyReport rep = compare_distmatrix_snapshots(
                M,
                snap_dist_off.data(), static_cast<int32_t>(snap_dist_off.size()),
                snap_dists.data(),    static_cast<int32_t>(snap_dists.size()),
                snap_hop_off.data(),  static_cast<int32_t>(snap_hop_off.size()),
                snap_hops.data(),     static_cast<int32_t>(snap_hops.size()),
                snap_bypass.data(),   static_cast<int32_t>(snap_bypass.size()),
                dist_mat->row_offsets.data, dist_mat->row_offsets.size,
                dist_mat->values.data,      dist_mat->values.size,
                hop_mat->row_offsets.data,  hop_mat->row_offsets.size,
                hop_mat->values.data,       hop_mat->values.size,
                nearest_bypass->data,       nearest_bypass->size,
                &samples,
                10);

            g_dm.verify_calls_completed.fetch_add(1, std::memory_order_relaxed);
            g_dm.verify_total_pairs_checked.fetch_add(rep.total_pairs_checked, std::memory_order_relaxed);
            g_dm.verify_total_bypass_checked.fetch_add(rep.total_bypass_checked, std::memory_order_relaxed);
            g_dm.verify_dist_mismatches.fetch_add(rep.dist_mismatches, std::memory_order_relaxed);
            g_dm.verify_hop_mismatches.fetch_add(rep.hop_mismatches, std::memory_order_relaxed);
            g_dm.verify_bypass_mismatches.fetch_add(rep.bypass_mismatches, std::memory_order_relaxed);
            if (rep.size_mismatch) {
                g_dm.verify_size_mismatches.fetch_add(1, std::memory_order_relaxed);
            }
            if (rep.row_offset_mismatch) {
                g_dm.verify_row_offset_mismatches.fetch_add(1, std::memory_order_relaxed);
            }
            g_dm.verify_vanilla_total_us.fetch_add(van_us, std::memory_order_relaxed);

            const bool exact_ok =
                !rep.size_mismatch && !rep.row_offset_mismatch &&
                rep.dist_mismatches == 0 && rep.hop_mismatches == 0 && rep.bypass_mismatches == 0;
            const double fast_ms = static_cast<double>(dt_us) / 1000.0;
            const double van_ms  = static_cast<double>(van_us) / 1000.0;
            const double speedup = (fast_ms > 0.0) ? (van_ms / fast_ms) : 0.0;

            dm_logf("DISTMATRIX VERIFY [%s] #%llu: pairs=%llu bypass=%llu dist_mismatches=%llu "
                    "hop_mismatches=%llu bypass_mismatches=%llu size_mismatch=%d row_off_mismatch=%d "
                    "| fast=%.2f ms vanilla=%.2f ms (%.1fx)",
                    exact_ok ? "PASS" : "FAIL",
                    static_cast<unsigned long long>(verify_idx),
                    static_cast<unsigned long long>(rep.total_pairs_checked),
                    static_cast<unsigned long long>(rep.total_bypass_checked),
                    static_cast<unsigned long long>(rep.dist_mismatches),
                    static_cast<unsigned long long>(rep.hop_mismatches),
                    static_cast<unsigned long long>(rep.bypass_mismatches),
                    rep.size_mismatch ? 1 : 0,
                    rep.row_offset_mismatch ? 1 : 0,
                    fast_ms,
                    van_ms,
                    speedup);

            for (size_t si = 0; si < samples.size(); ++si) {
                const auto& m = samples[si];
                const char* kind_str = (m.kind == DistMatrixMismatchSample::Kind::Dist)
                    ? "dist"
                    : ((m.kind == DistMatrixMismatchSample::Kind::Hop) ? "hop" : "bypass");
                dm_logf("DISTMATRIX VERIFY MISMATCH [%s] #%zu: u=%d v=%d fast=%lld vanilla=%lld",
                        kind_str,
                        si + 1u,
                        m.u,
                        m.v,
                        static_cast<long long>(m.fast_val),
                        static_cast<long long>(m.vanilla_val));
            }
        }
    }
}

} // namespace

// ============================================================================
// Public Solver & Helper Implementations
// ============================================================================

#include "kernels/distmatrix_kernel.inl"

// ============================================================================
// Stage 3A Module Entry Points (mt_module.h contract)
// ============================================================================

const DistMatrixHookSpec* get_stellaris_distmatrix_hook_specs(size_t* out_count) {
    if (out_count) *out_count = sizeof(kDistMatrixHookSpecs) / sizeof(kDistMatrixHookSpecs[0]);
    return kDistMatrixHookSpecs;
}

DistMatrixStatsSnapshot get_opt_distmatrix_stats() {
    DistMatrixStatsSnapshot snap{};
    snap.enabled             = g_dm.enabled;
    snap.installed           = g_dm.installed;
    snap.hooks_ok            = g_dm.hooks_ok;
    snap.hooks_failed        = g_dm.hooks_failed;
    snap.worker_threads      = g_dm.worker_threads;
    snap.calls               = g_dm.calls.load(std::memory_order_relaxed);
    snap.fast_calls          = g_dm.fast_calls.load(std::memory_order_relaxed);
    snap.fallback_calls      = g_dm.fallback_calls.load(std::memory_order_relaxed);
    snap.total_ms            = static_cast<double>(g_dm.total_us.load(std::memory_order_relaxed)) / 1000.0;
    snap.last_ms             = static_cast<double>(g_dm.last_us.load(std::memory_order_relaxed)) / 1000.0;
    snap.last_num_systems    = g_dm.last_num_systems.load(std::memory_order_relaxed);
    snap.last_active_systems = g_dm.last_active_systems.load(std::memory_order_relaxed);
    snap.last_num_edges      = g_dm.last_num_edges.load(std::memory_order_relaxed);
    snap.last_num_components = g_dm.last_num_components.load(std::memory_order_relaxed);
    AcquireSRWLockShared(&g_dm.reason_lock);
    std::memcpy(snap.last_fallback_reason, g_dm.last_fallback_reason, sizeof(snap.last_fallback_reason));
    ReleaseSRWLockShared(&g_dm.reason_lock);
    snap.verify_limit                 = g_dm.verify_limit;
    snap.verify_calls                 = g_dm.verify_calls_completed.load(std::memory_order_relaxed);
    snap.verify_total_pairs_checked   = g_dm.verify_total_pairs_checked.load(std::memory_order_relaxed);
    snap.verify_total_bypass_checked  = g_dm.verify_total_bypass_checked.load(std::memory_order_relaxed);
    snap.verify_dist_mismatches       = g_dm.verify_dist_mismatches.load(std::memory_order_relaxed);
    snap.verify_hop_mismatches        = g_dm.verify_hop_mismatches.load(std::memory_order_relaxed);
    snap.verify_bypass_mismatches     = g_dm.verify_bypass_mismatches.load(std::memory_order_relaxed);
    snap.verify_size_mismatches       = g_dm.verify_size_mismatches.load(std::memory_order_relaxed);
    snap.verify_row_offset_mismatches = g_dm.verify_row_offset_mismatches.load(std::memory_order_relaxed);
    snap.verify_vanilla_total_ms      = static_cast<double>(g_dm.verify_vanilla_total_us.load(std::memory_order_relaxed)) / 1000.0;
    return snap;
}

OptModuleResult init_opt_distmatrix(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "distmatrix";

    g_dm.exe_base     = ctx.exe_base;
    g_dm.log_fn       = ctx.log_fn;
    g_dm.enabled      = mts_env_bool(L"MTS_OPT_DISTMATRIX", false);
    g_dm.verify_limit = 0ULL;

    if (!g_dm.enabled) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_DISTMATRIX=0)");
        return res;
    }

    // Parse optional live shadow-verification mode (MTS_DISTMATRIX_VERIFY=1|all|N)
    wchar_t verify_buf[64] = {};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_DISTMATRIX_VERIFY", verify_buf, 64);
    if (vlen > 0 && vlen < 64) {
        g_dm.verify_limit = parse_distmatrix_verify_limit(verify_buf);
    }

    // Choose optimal worker thread count (allow override via MTS_DISTMATRIX_THREADS).
    // Default uses all logical processors (capped at 32) because per-thread working set
    // (~70-140 KB) fits easily inside L2/L3 even with 2-way SMT on 5800X3D.
    const int env_threads = mts_env_int(L"MTS_DISTMATRIX_THREADS", 0);
    uint32_t threads = 0;
    if (env_threads > 0) {
        threads = static_cast<uint32_t>(env_threads);
    } else if (ctx.logical_processors > 0) {
        threads = ctx.logical_processors;
    } else if (ctx.physical_cores > 0) {
        threads = ctx.physical_cores;
    } else {
        threads = std::thread::hardware_concurrency();
    }
    if (threads == 0) threads = 1u;
    if (threads > 32u) threads = 32u;
    g_dm.worker_threads = threads;

    res.enabled = true;
    const auto& spec = kDistMatrixHookSpecs[0];
    const uintptr_t target_addr = ctx.exe_base + spec.rva;
    void* orig_tramp = nullptr;

    const bool ok = mts_install_detour(
        spec.name,
        target_addr,
        reinterpret_cast<void*>(&detour_recalc_galactic_distance_matrix),
        &orig_tramp,
        spec.expected_sig,
        spec.sig_len);

    if (ok && orig_tramp) {
        g_dm.orig_recalc_fn = reinterpret_cast<RecalcDistMatrixFn>(orig_tramp);
        g_dm.installed      = true;
        g_dm.hooks_ok       = 1;
        g_dm.hooks_failed   = 0;
        res.installed       = true;
        res.hooks_ok        = 1;
        res.hooks_failed    = 0;
        const char* vmode = (g_dm.verify_limit == 0ULL)
            ? "off"
            : ((g_dm.verify_limit == (std::numeric_limits<uint64_t>::max)()) ? "all" : "limited");
        std::snprintf(res.summary, sizeof(res.summary),
                      "hooked 0x%08x (RecalcGalacticDistanceMatrix), threads=%u, verify=%s",
                      spec.rva, g_dm.worker_threads, vmode);
    } else {
        g_dm.installed    = false;
        g_dm.hooks_ok     = 0;
        g_dm.hooks_failed = 1;
        res.installed     = false;
        res.hooks_ok      = 0;
        res.hooks_failed  = 1;
        std::snprintf(res.summary, sizeof(res.summary),
                      "FAILED to hook 0x%08x (signature mismatch or detour error)",
                      spec.rva);
    }
    return res;
}

void shutdown_opt_distmatrix(bool /*process_terminating*/) {
    // No persistent worker threads or custom heap allocations to tear down;
    // detour restoration on dynamic unload is handled centrally by mts_uninstall_all_detours().
    g_dm.installed = false;
}

void append_opt_distmatrix_json(char* buf, size_t buf_cap, size_t* pos) {
    const DistMatrixStatsSnapshot s = get_opt_distmatrix_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    char verify_mode_str[32] = "off";
    if (s.verify_limit == (std::numeric_limits<uint64_t>::max)()) {
        std::snprintf(verify_mode_str, sizeof(verify_mode_str), "all");
    } else if (s.verify_limit == 1ULL) {
        std::snprintf(verify_mode_str, sizeof(verify_mode_str), "first");
    } else if (s.verify_limit > 1ULL) {
        std::snprintf(verify_mode_str, sizeof(verify_mode_str), "%llu",
                      static_cast<unsigned long long>(s.verify_limit));
    }

    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"target_rva\": \"0x%08x\", "
        "\"worker_threads\": %u, "
        "\"calls\": %llu, "
        "\"fast_calls\": %llu, "
        "\"fallback_calls\": %llu, "
        "\"total_ms\": %.3f, "
        "\"last_ms\": %.3f, "
        "\"last_num_systems\": %u, "
        "\"last_active_systems\": %u, "
        "\"last_num_edges\": %u, "
        "\"last_num_components\": %u, "
        "\"last_fallback_reason\": \"%s\", "
        "\"verify_mode\": \"%s\", "
        "\"verify_calls\": %llu, "
        "\"verify_total_pairs_checked\": %llu, "
        "\"verify_total_bypass_checked\": %llu, "
        "\"verify_dist_mismatches\": %llu, "
        "\"verify_hop_mismatches\": %llu, "
        "\"verify_bypass_mismatches\": %llu, "
        "\"verify_size_mismatches\": %llu, "
        "\"verify_row_offset_mismatches\": %llu, "
        "\"verify_vanilla_total_ms\": %.3f"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        distmatrix_rva::kRecalcGalacticDistanceMatrix,
        s.worker_threads,
        static_cast<unsigned long long>(s.calls),
        static_cast<unsigned long long>(s.fast_calls),
        static_cast<unsigned long long>(s.fallback_calls),
        s.total_ms,
        s.last_ms,
        s.last_num_systems,
        s.last_active_systems,
        s.last_num_edges,
        s.last_num_components,
        s.last_fallback_reason,
        verify_mode_str,
        static_cast<unsigned long long>(s.verify_calls),
        static_cast<unsigned long long>(s.verify_total_pairs_checked),
        static_cast<unsigned long long>(s.verify_total_bypass_checked),
        static_cast<unsigned long long>(s.verify_dist_mismatches),
        static_cast<unsigned long long>(s.verify_hop_mismatches),
        static_cast<unsigned long long>(s.verify_bypass_mismatches),
        static_cast<unsigned long long>(s.verify_size_mismatches),
        static_cast<unsigned long long>(s.verify_row_offset_mismatches),
        s.verify_vanilla_total_ms);
}

} // namespace mts
