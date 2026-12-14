#include "hook.h"
#include "mt_module.h"
#include "opt_distmatrix.h"
#include "pal/pal_env.h"
#include "pal/pal_platform.h"
#include "pal/pal_sync.h"
#include "pal/pal_time.h"

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <mutex>
#include <thread>
#include <vector>

namespace mts {

namespace {

// ============================================================================
// Audited Stellaris Cygnus v4.5.2 (9776) macOS ARM64 Offsets & Signatures
// ============================================================================
namespace cygnus_macos_rva {

// Hook target: CGalacticDistanceCache::BuildHyperlaneDistances(CPdxArray<TPdxRef<CGalacticObject>, int> const&)
inline constexpr uint32_t kBuildHyperlaneDistances = 0x00576dd0u;
inline constexpr uint8_t  kBuildHyperlaneSig[16] = {
    0xe9, 0x23, 0xb9, 0x6d, 0xfc, 0x6f, 0x01, 0xa9,
    0xfa, 0x67, 0x02, 0xa9, 0xf8, 0x5f, 0x03, 0xa9
};

// Native helper functions (AAPCS64)
inline constexpr uint32_t kDistTableInit           = 0x00577254u; // CTriangularLookupTable<CFixedPoint,...>::Init
inline constexpr uint32_t kHopTableInit            = 0x00577474u; // CTriangularLookupTable<uint16_t,...>::Init
inline constexpr uint32_t kCreateDistanceToBypass  = 0x00577690u; // CreateDistanceToBypassCache
inline constexpr uint32_t kHighestGalObjIdx        = 0x0074dd24u; // CGameState::GetHighestGalacticObjectIndex
inline constexpr uint32_t kOperatorNewArr          = 0x02998448u; // operator new[](unsigned long) stub

// Globals relative to exe_base (_dyld_get_image_header(0))
inline constexpr uint32_t kGalObjectPoolPtr        = 0x032a2768u; // TPdxRef<CGalacticObject>::_pDatabase
inline constexpr uint32_t kNullGalObjectPtr        = 0x032a2680u; // TPdxNullObject<CGalacticObject>::_pInstance
inline constexpr uint32_t kGameStatePtr            = 0x032ed460u; // g_CurrentGameState
inline constexpr uint32_t kVNegOne                 = 0x02d9e728u; // CFixedPoint -1.0 (-100000)
inline constexpr uint32_t kPreallocPtrArrayVtable  = 0x0304e200u; // vtable CPdxPreAllocatedArray<CGalacticObject const*, int> + 0x10

// CGalacticDistanceCache (self = x0) layout
inline constexpr size_t   kSelfNearestBypassOff    = 0x00u;
inline constexpr size_t   kSelfDistMatrixOff       = 0x18u;
inline constexpr size_t   kSelfHopMatrixOff        = 0x48u;

// CEntityPool / CGalacticObject / CHyperlane offsets (Cygnus v4.5.2 ARM64)
inline constexpr size_t   kPoolSlotsOff            = 0x18u;
inline constexpr size_t   kPoolCapacityOff         = 0x20u;
inline constexpr size_t   kPoolMaxIdOff            = 0x24u;
inline constexpr size_t   kGalObjHandleOff         = 0x08u;
inline constexpr size_t   kGalObjIsValidVtblSlot   = 2u;     // Itanium ABI vtbl[2] (+0x10)
inline constexpr size_t   kGalObjHyperlanesDataOff = 0x588u;
inline constexpr size_t   kGalObjHyperlanesCntOff  = 0x594u;
inline constexpr size_t   kHyperlaneStride         = 0x20u;
inline constexpr size_t   kHyperlaneTargetOff      = 0x08u;
inline constexpr size_t   kHyperlaneWeightOff      = 0x10u;

} // namespace cygnus_macos_rva

constexpr int32_t kMinFastPathSystems = 16;
constexpr int32_t kMaxSafeSystems     = 65535;

using BuildHyperlaneDistFn = void (*)(void* self, const PdxArrayRaw<uint32_t>* system_ids);
using DistTableInitFn      = void (*)(PdxTriangularMatrixRaw<int64_t>* mat, uint32_t M, const int64_t* fill_val);
using HopTableInitFn       = void (*)(PdxTriangularMatrixRaw<uint16_t>* mat, uint32_t M, const uint16_t* fill_val);
using CreateBypassCacheFn  = void (*)(const PdxArrayRaw<void*>* systems_view,
                                      const PdxTriangularMatrixRaw<int64_t>* dist_mat,
                                      int64_t* out_bypass);
using HighestGalObjIdxFn   = int32_t (*)(const void* gs);
using OperatorNewArrFn     = void* (*)(size_t bytes);
using DeleteDataPtrFn      = void (*)(void* arr);
using GalObjIsValidFn      = bool (*)(void* obj);

struct DistMatrixState {
    uintptr_t             exe_base       = 0;
    MtLogFn               log_fn         = nullptr;
    bool                  enabled        = false;
    bool                  installed      = false;
    uint32_t              hooks_ok       = 0;
    uint32_t              hooks_failed   = 0;
    uint32_t              worker_threads = 1;
    BuildHyperlaneDistFn  orig_fn        = nullptr;

    std::atomic<uint64_t> calls{0};
    std::atomic<uint64_t> fast_calls{0};
    std::atomic<uint64_t> fallback_calls{0};
    std::atomic<uint64_t> total_us{0};
    std::atomic<uint64_t> last_us{0};
    std::atomic<uint32_t> last_num_systems{0};
    std::atomic<uint32_t> last_active_systems{0};
    std::atomic<uint32_t> last_num_edges{0};
    std::atomic<uint32_t> last_num_components{0};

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

    MtsRwLock             reason_lock{};
    char                  last_fallback_reason[64] = "none";
};

DistMatrixState g_dm{};

template <typename... Args>
void dm_logf(const char* fmt, Args... args) {
    MtLogFn fn = g_dm.log_fn;
    if (fn) {
        fn(fmt, args...);
    }
}

void set_fallback_reason(const char* reason) {
    MtsExclusiveGuard g(g_dm.reason_lock);
    std::snprintf(g_dm.last_fallback_reason, sizeof(g_dm.last_fallback_reason),
                  "%s", reason ? reason : "unknown");
}

inline void* resolve_galactic_object(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept {
    if (pool) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + cygnus_macos_rva::kPoolCapacityOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + cygnus_macos_rva::kPoolSlotsOff);
            if (slots) {
                void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj) {
                    const uint32_t obj_h = *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + cygnus_macos_rva::kGalObjHandleOff);
                    if (obj_h == handle) {
                        return obj;
                    }
                }
            }
        }
    }
    return null_obj;
}

inline bool galactic_object_is_valid(void* obj) noexcept {
    if (!obj) return false;
    void** vtbl = *reinterpret_cast<void***>(obj);
    if (!vtbl || !vtbl[cygnus_macos_rva::kGalObjIsValidVtblSlot]) return false;
    auto fn = reinterpret_cast<GalObjIsValidFn>(vtbl[cygnus_macos_rva::kGalObjIsValidVtblSlot]);
    return fn(obj);
}

void detour_build_hyperlane_distances(void* self, const PdxArrayRaw<uint32_t>* system_ids) {
    const uint64_t t0 = mts_qpc_now();
    const uint64_t freq = mts_qpc_freq();
    g_dm.calls.fetch_add(1, std::memory_order_relaxed);

    auto invoke_fallback = [&](const char* reason) {
        g_dm.fallback_calls.fetch_add(1, std::memory_order_relaxed);
        set_fallback_reason(reason);
        dm_logf("DISTMATRIX fallback -> orig_fn (reason=%s)", reason);
        if (g_dm.orig_fn) {
            g_dm.orig_fn(self, system_ids);
        }
        const uint64_t dt_us = ((mts_qpc_now() - t0) * 1000000ULL) / freq;
        g_dm.last_us.store(dt_us, std::memory_order_relaxed);
        g_dm.total_us.fetch_add(dt_us, std::memory_order_relaxed);
    };

    const uintptr_t base = g_dm.exe_base;
    if (!base || !self || !system_ids || !system_ids->data || system_ids->size <= 0) {
        invoke_fallback("invalid_input_args");
        return;
    }

    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(base + cygnus_macos_rva::kGalObjectPoolPtr);
    void* null_obj      = *reinterpret_cast<void* const*>(base + cygnus_macos_rva::kNullGalObjectPtr);
    const void* gs      = *reinterpret_cast<const void* const*>(base + cygnus_macos_rva::kGameStatePtr);
    if (!pool || !null_obj || !gs) {
        invoke_fallback("null_global_singleton");
        return;
    }

    const int32_t max_id = *reinterpret_cast<const int32_t*>(pool + cygnus_macos_rva::kPoolMaxIdOff);
    const int32_t M      = max_id + 1;
    if (M < kMinFastPathSystems) {
        invoke_fallback("below_threshold_systems");
        return;
    }
    if (M > kMaxSafeSystems) {
        invoke_fallback("exceeds_max_safe_systems");
        return;
    }

    const auto fn_highest_idx = reinterpret_cast<HighestGalObjIdxFn>(base + cygnus_macos_rva::kHighestGalObjIdx);
    const int32_t highest_idx   = fn_highest_idx(gs);
    const int32_t bypass_arr_sz = highest_idx + 1;
    if (highest_idx < 0 || bypass_arr_sz < M || bypass_arr_sz > kMaxSafeSystems) {
        invoke_fallback("bypass_array_size_mismatch");
        return;
    }

    // Step 1: Resolve valid CGalacticObject* pointers (dense `valid_systems` for CreateDistanceToBypassCache
    // AND id-indexed `systems` for extract_and_validate_csr_with_layout).
    std::vector<void*> systems(static_cast<size_t>(M), nullptr);
    std::vector<void*> valid_systems;
    const int32_t num_handles = system_ids->size;
    valid_systems.reserve(static_cast<size_t>(num_handles));
    const uint32_t* handles = system_ids->data;
    for (int32_t i = 0; i < num_handles; ++i) {
        void* obj = resolve_galactic_object(pool, null_obj, handles[i]);
        if (galactic_object_is_valid(obj)) {
            const uint32_t id = (*reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(obj) + cygnus_macos_rva::kGalObjHandleOff)) & 0x00FFFFFFu;
            if (id < static_cast<uint32_t>(M)) {
                systems[id] = obj;
                valid_systems.push_back(obj);
            }
        }
    }

    // Step 2: Build & validate flat CSR BEFORE mutating self->dist_mat / hop_mat / nearest_bypass
    DistMatrixPoolLayout layout{};
    layout.pool_slots_off       = cygnus_macos_rva::kPoolSlotsOff;
    layout.pool_cap_off         = cygnus_macos_rva::kPoolCapacityOff;
    layout.gal_obj_handle_off   = cygnus_macos_rva::kGalObjHandleOff;
    layout.gal_obj_hl_data_off  = cygnus_macos_rva::kGalObjHyperlanesDataOff;
    layout.gal_obj_hl_count_off = cygnus_macos_rva::kGalObjHyperlanesCntOff;
    layout.hl_stride            = cygnus_macos_rva::kHyperlaneStride;
    layout.hl_target_off        = cygnus_macos_rva::kHyperlaneTargetOff;
    layout.hl_weight_off        = cygnus_macos_rva::kHyperlaneWeightOff;

    CsrGraph graph{};
    uint32_t active_systems = 0;
    const char* fail_reason = "unknown";
    if (!extract_and_validate_csr_with_layout(pool, null_obj, M, systems, layout, &graph, &active_systems, &fail_reason)) {
        invoke_fallback(fail_reason);
        return;
    }

    // Step 3: Initialize self->dist_mat and self->hop_mat using Stellaris's own Init helpers
    auto* self_b         = static_cast<uint8_t*>(self);
    auto* nearest_bypass = reinterpret_cast<PdxArrayRaw<int64_t>*>(self_b + cygnus_macos_rva::kSelfNearestBypassOff);
    auto* dist_mat       = reinterpret_cast<PdxTriangularMatrixRaw<int64_t>*>(self_b + cygnus_macos_rva::kSelfDistMatrixOff);
    auto* hop_mat        = reinterpret_cast<PdxTriangularMatrixRaw<uint16_t>*>(self_b + cygnus_macos_rva::kSelfHopMatrixOff);

    const auto fn_dist_init = reinterpret_cast<DistTableInitFn>(base + cygnus_macos_rva::kDistTableInit);
    const auto fn_hop_init  = reinterpret_cast<HopTableInitFn>(base + cygnus_macos_rva::kHopTableInit);
    const auto* vnegone_ptr = reinterpret_cast<const int64_t*>(base + cygnus_macos_rva::kVNegOne);
    const uint16_t unreachable_hops = 0xFFFFu;

    dist_mat->values.size      = 0;
    dist_mat->row_offsets.size = 0;
    fn_dist_init(dist_mat, static_cast<uint32_t>(M), vnegone_ptr);

    hop_mat->values.size       = 0;
    hop_mat->row_offsets.size  = 0;
    fn_hop_init(hop_mat, static_cast<uint32_t>(M), &unreachable_hops);

    // Step 4: Parallel Flat-CSR All-Pairs Shortest Path Solve (identical bit-exact output)
    CsrSolveMetrics metrics{};
    if (dist_mat->values.data && hop_mat->values.data && dist_mat->row_offsets.data && dist_mat->values.size > 0) {
        solve_apsp_csr_parallel(
            graph,
            dist_mat->row_offsets.data,
            dist_mat->values.data,
            hop_mat->values.data,
            g_dm.worker_threads,
            &metrics);
    }

    // Step 5: Grow self->nearest_bypass matching 0x100577098..0x1005770fc & invoke native CreateDistanceToBypassCache
    if (nearest_bypass->size <= highest_idx && nearest_bypass->capacity <= highest_idx) {
        const float scaled = static_cast<float>(nearest_bypass->capacity) * 1.5f;
        const int32_t grown = static_cast<int32_t>(scaled);
        const int32_t new_cap = (grown > bypass_arr_sz) ? grown : bypass_arr_sz;
        const auto fn_new_arr = reinterpret_cast<OperatorNewArrFn>(base + cygnus_macos_rva::kOperatorNewArr);
        auto* new_buf = static_cast<int64_t*>(fn_new_arr(static_cast<size_t>(new_cap) * sizeof(int64_t)));
        if (nearest_bypass->data && nearest_bypass->size > 0) {
            std::memcpy(new_buf, nearest_bypass->data, static_cast<size_t>(nearest_bypass->size) * sizeof(int64_t));
        }
        void** vtbl = *reinterpret_cast<void***>(nearest_bypass);
        if (vtbl && vtbl[4]) {
            reinterpret_cast<DeleteDataPtrFn>(vtbl[4])(nearest_bypass);
        }
        nearest_bypass->data     = new_buf;
        nearest_bypass->capacity = new_cap;
    }
    nearest_bypass->size = bypass_arr_sz;

    PdxArrayRaw<void*> systems_view{};
    systems_view.vtable   = reinterpret_cast<void*>(base + cygnus_macos_rva::kPreallocPtrArrayVtable);
    systems_view.data     = valid_systems.empty() ? nullptr : valid_systems.data();
    systems_view.capacity = static_cast<int32_t>(valid_systems.size());
    systems_view.size     = static_cast<int32_t>(valid_systems.size());

    const auto fn_create_bypass = reinterpret_cast<CreateBypassCacheFn>(base + cygnus_macos_rva::kCreateDistanceToBypass);
    fn_create_bypass(&systems_view, dist_mat, nearest_bypass->data);

    // Step 6: Telemetry
    const uint64_t dt_us = ((mts_qpc_now() - t0) * 1000000ULL) / freq;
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

    // Step 7: Optional online byte-exact shadow verification (MTS_DISTMATRIX_VERIFY=1|all|N)
    if (g_dm.verify_limit > 0 && g_dm.orig_fn) {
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

            dm_logf("DISTMATRIX VERIFY #%llu: invoking vanilla BuildHyperlaneDistances(0x00576dd0) for byte-exact shadow check "
                    "(M=%d, pairs=%d, bypass=%d)...",
                    static_cast<unsigned long long>(verify_idx), M, f_dval_sz, f_byp_sz);

            const uint64_t tv0 = mts_qpc_now();
            g_dm.orig_fn(self, system_ids);
            const uint64_t van_us = ((mts_qpc_now() - tv0) * 1000000ULL) / freq;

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
            if (rep.size_mismatch) g_dm.verify_size_mismatches.fetch_add(1, std::memory_order_relaxed);
            if (rep.row_offset_mismatch) g_dm.verify_row_offset_mismatches.fetch_add(1, std::memory_order_relaxed);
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
                        kind_str, si + 1u, m.u, m.v,
                        static_cast<long long>(m.fast_val),
                        static_cast<long long>(m.vanilla_val));
            }
        }
    }
}

constexpr DistMatrixHookSpec make_macos_distmatrix_hook_spec() noexcept {
    DistMatrixHookSpec spec{
        "BuildHyperlaneDistances",
        cygnus_macos_rva::kBuildHyperlaneDistances,
        {},
        sizeof(cygnus_macos_rva::kBuildHyperlaneSig)
    };
    for (size_t i = 0; i < sizeof(cygnus_macos_rva::kBuildHyperlaneSig); ++i) {
        spec.expected_sig[i] = cygnus_macos_rva::kBuildHyperlaneSig[i];
    }
    return spec;
}

const DistMatrixHookSpec kMacosDistMatrixHookSpecs[1] = {
    make_macos_distmatrix_hook_spec()
};

} // namespace

const DistMatrixHookSpec* get_stellaris_distmatrix_hook_specs(size_t* out_count) {
    if (out_count) *out_count = 1u;
    return kMacosDistMatrixHookSpecs;
}

DistMatrixStatsSnapshot get_opt_distmatrix_stats() {
    DistMatrixStatsSnapshot snap{};
    snap.enabled                      = g_dm.enabled;
    snap.installed                    = g_dm.installed;
    snap.hooks_ok                     = g_dm.hooks_ok;
    snap.hooks_failed                 = g_dm.hooks_failed;
    snap.worker_threads               = g_dm.worker_threads;
    snap.calls                        = g_dm.calls.load(std::memory_order_relaxed);
    snap.fast_calls                   = g_dm.fast_calls.load(std::memory_order_relaxed);
    snap.fallback_calls               = g_dm.fallback_calls.load(std::memory_order_relaxed);
    snap.total_ms                     = static_cast<double>(g_dm.total_us.load(std::memory_order_relaxed)) / 1000.0;
    snap.last_ms                      = static_cast<double>(g_dm.last_us.load(std::memory_order_relaxed)) / 1000.0;
    snap.last_num_systems             = g_dm.last_num_systems.load(std::memory_order_relaxed);
    snap.last_active_systems          = g_dm.last_active_systems.load(std::memory_order_relaxed);
    snap.last_num_edges               = g_dm.last_num_edges.load(std::memory_order_relaxed);
    snap.last_num_components          = g_dm.last_num_components.load(std::memory_order_relaxed);
    {
        MtsSharedGuard g(g_dm.reason_lock);
        std::memcpy(snap.last_fallback_reason, g_dm.last_fallback_reason, sizeof(snap.last_fallback_reason));
    }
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
    g_dm.enabled      = mts_env_bool("MTS_OPT_DISTMATRIX", false);
    g_dm.verify_limit = 0ULL;

    if (!g_dm.enabled) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_DISTMATRIX=0)");
        return res;
    }

    char verify_utf8[64] = {};
    if (mts_env_get("MTS_DISTMATRIX_VERIFY", verify_utf8, sizeof(verify_utf8))) {
        wchar_t wverify[64] = {};
        for (size_t i = 0; i + 1 < sizeof(verify_utf8) && verify_utf8[i] != '\0'; ++i) {
            wverify[i] = static_cast<wchar_t>(static_cast<unsigned char>(verify_utf8[i]));
        }
        g_dm.verify_limit = parse_distmatrix_verify_limit(wverify);
    }

    const int env_threads = mts_env_int("MTS_DISTMATRIX_THREADS", 0);
    uint32_t threads = 0u;
    if (env_threads > 0) {
        threads = static_cast<uint32_t>(env_threads);
    } else if (ctx.perf_cores > 0) {
        threads = ctx.perf_cores;
    } else if (ctx.physical_cores > 0) {
        threads = ctx.physical_cores;
    } else {
        threads = std::thread::hardware_concurrency();
    }
    if (threads == 0u) threads = 1u;
    if (threads > 32u) threads = 32u;
    g_dm.worker_threads = threads;

    res.enabled = true;
    const uintptr_t target_addr = ctx.exe_base + cygnus_macos_rva::kBuildHyperlaneDistances;
    void* orig_tramp = nullptr;

    const bool ok = mts_install_detour(
        "BuildHyperlaneDistances",
        target_addr,
        reinterpret_cast<void*>(&detour_build_hyperlane_distances),
        &orig_tramp,
        cygnus_macos_rva::kBuildHyperlaneSig,
        sizeof(cygnus_macos_rva::kBuildHyperlaneSig));

    if (ok && orig_tramp) {
        g_dm.orig_fn      = reinterpret_cast<BuildHyperlaneDistFn>(orig_tramp);
        g_dm.installed    = true;
        g_dm.hooks_ok     = 1u;
        g_dm.hooks_failed = 0u;
        res.installed     = true;
        res.hooks_ok      = 1u;
        res.hooks_failed  = 0u;
        std::snprintf(res.summary, sizeof(res.summary),
                      "hooked 0x%08x -> parallel CSR (%u P-threads, verify=%llu)",
                      cygnus_macos_rva::kBuildHyperlaneDistances,
                      g_dm.worker_threads,
                      static_cast<unsigned long long>(g_dm.verify_limit));
    } else {
        g_dm.installed    = false;
        g_dm.hooks_ok     = 0u;
        g_dm.hooks_failed = 1u;
        res.installed     = false;
        res.hooks_ok      = 0u;
        res.hooks_failed  = 1u;
        std::snprintf(res.summary, sizeof(res.summary),
                      "FAILED hooking BuildHyperlaneDistances @ 0x%08x",
                      cygnus_macos_rva::kBuildHyperlaneDistances);
    }
    return res;
}

void shutdown_opt_distmatrix(bool /*process_terminating*/) {
    g_dm.installed = false;
}

void append_opt_distmatrix_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_dm.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    const DistMatrixStatsSnapshot s = get_opt_distmatrix_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"installed\": %s, \"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"worker_threads\": %u, \"calls\": %llu, \"fast_calls\": %llu, \"fallback_calls\": %llu, "
        "\"total_ms\": %.3f, \"last_ms\": %.3f, \"last_num_systems\": %u, \"last_active_systems\": %u, "
        "\"last_num_edges\": %u, \"last_num_components\": %u, "
        "\"verify_limit\": %llu, \"verify_calls\": %llu, "
        "\"verify_total_pairs_checked\": %llu, \"verify_total_bypass_checked\": %llu, "
        "\"verify_dist_mismatches\": %llu, \"verify_hop_mismatches\": %llu, "
        "\"verify_bypass_mismatches\": %llu, \"verify_size_mismatches\": %llu, "
        "\"verify_row_offset_mismatches\": %llu, \"verify_vanilla_total_ms\": %.3f}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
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
        static_cast<unsigned long long>(s.verify_limit),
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
