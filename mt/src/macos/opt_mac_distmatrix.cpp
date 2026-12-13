#include "opt_mac_distmatrix.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <mutex>
#include <new>
#include <thread>
#include <vector>

#if defined(__APPLE__)
#include <pthread.h>
#include <pthread/qos.h>
#include <strings.h>
#endif

namespace mts::mac {

namespace {

// ============================================================================
// Audited ARM64 Hook Specification (Stellaris v4.6.2 / 9281, arm64 slice)
// ============================================================================
// RVA 0x005bc4ac (CGalacticDistanceCache::UpdateHyperlaneDistances):
//   E9 23 B9 6D   stp  d9, d8, [sp, #-0x70]!
//   FC 6F 01 A9   stp  x28, x27, [sp, #0x10]
//   FA 67 02 A9   stp  x26, x25, [sp, #0x20]
constexpr MacDistMatrixHookSpec kMacDistMatrixHookSpecs[] = {
    {
        "RecalcGalacticDistanceMatrix",
        0x005bc4acu,
        {0xE9, 0x23, 0xB9, 0x6D, 0xFC, 0x6F, 0x01, 0xA9, 0xFA, 0x67, 0x02, 0xA9},
        12
    },
};
static_assert(
    kMacDistMatrixHookSpecs[0].rva == mac_distmatrix_rva::kRvaRecalcGalacticDistanceMatrix,
    "Hook spec RVA must match mac_distmatrix_rva::kRvaRecalcGalacticDistanceMatrix");

constexpr int32_t kMinFastPathSystems = 64;
constexpr int32_t kMaxSafeSystems     = 32767;
constexpr int64_t kMaxSafeTotalWeight = (std::numeric_limits<int64_t>::max)() / 4;

// Function pointer typedefs matching ARM64 AAPCS64
using RecalcDistMatrixFn      = void (*)(void* self, const MacPdxArrayRaw<uint32_t>* system_ids);
using InitResizeDistMatFn     = void (*)(MacPdxTriangularMatrixRaw<int64_t>* mat, int32_t num_nodes, const int64_t* fill_val);
using InitResizeHopMatFn      = void (*)(MacPdxTriangularMatrixRaw<uint16_t>* mat, int32_t num_nodes, const uint16_t* fill_val);
using ComputeNearestBypassFn  = void (*)(const MacPdxPreallocArrayRaw<void*>* systems,
                                         const MacPdxTriangularMatrixRaw<int64_t>* dist_matrix,
                                         int64_t* out_nearest_bypass);
using PdxAllocFn              = void* (*)(size_t bytes);
using PdxArrayFreeBufVfn      = void (*)(void* arr_self);
using GalObjIsValidVfn        = bool (*)(void* obj);

struct alignas(kAppleCacheLine) AlignedWorkCursor {
    std::atomic<int32_t> value{0};
};

struct alignas(kAppleCacheLine) MacDistMatrixState {
    bool               enabled        = false;
    bool               installed      = false;
    uint32_t           hooks_ok       = 0;
    uint32_t           hooks_failed   = 0;
    uintptr_t          exe_base       = 0;
    uint32_t           worker_threads = 1;
    uint64_t           cntfrq_hz      = 24000000ULL;
    MacLogFn           log_fn         = nullptr;
    RecalcDistMatrixFn orig_recalc_fn = nullptr;

    std::atomic<uint64_t> calls{0};
    std::atomic<uint64_t> fast_calls{0};
    std::atomic<uint64_t> fallback_calls{0};
    std::atomic<uint64_t> total_us{0};
    std::atomic<uint64_t> last_us{0};
    std::atomic<uint32_t> last_num_systems{0};
    std::atomic<uint32_t> last_active_systems{0};
    std::atomic<uint32_t> last_num_edges{0};
    std::atomic<uint32_t> last_num_components{0};

    std::mutex reason_mtx;
    char       last_fallback_reason[64] = {};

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

MacDistMatrixState g_dm{};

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
    std::lock_guard<std::mutex> lk(g_dm.reason_mtx);
    std::snprintf(g_dm.last_fallback_reason, sizeof(g_dm.last_fallback_reason), "%s", reason ? reason : "");
}

inline uint64_t read_ticks_now() noexcept {
#if defined(__aarch64__)
    uint64_t v = 0;
    asm volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
#else
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
#endif
}

inline uint64_t read_ticks_freq() noexcept {
#if defined(__aarch64__)
    if (g_dm.cntfrq_hz > 0) return g_dm.cntfrq_hz;
    uint64_t f = 0;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
    return f > 0 ? f : 24000000ULL;
#else
    return 1000000000ULL;
#endif
}

inline uint64_t ticks_to_us(uint64_t dt_ticks) noexcept {
    const uint64_t freq = read_ticks_freq();
    if (freq == 0) return 0;
    // Overflow-safe conversion for multi-minute 280s vanilla timings
    const uint64_t sec = dt_ticks / freq;
    const uint64_t rem = dt_ticks % freq;
    return sec * 1000000ULL + (rem * 1000000ULL) / freq;
}

inline int ascii_strcasecmp(const char* a, const char* b) noexcept {
#if defined(__APPLE__)
    return ::strcasecmp(a, b);
#else
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a - 'A' + 'a') : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b - 'A' + 'a') : *b;
        if (ca != cb) return static_cast<unsigned char>(ca) - static_cast<unsigned char>(cb);
        ++a;
        ++b;
    }
    return static_cast<unsigned char>(*a) - static_cast<unsigned char>(*b);
#endif
}

// ============================================================================
// Exact Stellaris arm64 CEntityPool (0x035aa848) Lookup & Itanium Vtable Call
// ============================================================================
// Matches 0x005bc5fc..0x005bc64c verbatim:
//   idx = handle & 0xFFFFFF
//   if (pool && idx < pool->capacity) {
//       obj = *(void**)(pool->slots + idx * 16 + 8);
//       if (obj && *(uint32_t*)(obj + 8) == handle) return obj;
//   }
//   return null_obj;
inline void* resolve_galactic_object(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept {
    if (pool) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + mac_distmatrix_rva::kPoolCapacityOffset);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + mac_distmatrix_rva::kPoolSlotsOffset);
            if (slots) {
                void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj) {
                    const uint32_t obj_handle = *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + mac_distmatrix_rva::kGalObjHandleOffset);
                    if (obj_handle == handle) {
                        return obj;
                    }
                }
            }
        }
    }
    return null_obj;
}

// Matches 0x005bc63c..0x005bc648:
//   ldr x8, [x24]; ldr x8, [x8, #0x10]; mov x0, x24; blr x8
// (Itanium ABI vtable[2] at byte offset +0x10; slots 0 and 1 are destructors).
inline bool galactic_object_is_valid(void* obj) {
    if (!obj) return false;
    const uint8_t* vtbl = *reinterpret_cast<const uint8_t* const*>(obj);
    if (!vtbl) return false;
    const uintptr_t fn_addr = *reinterpret_cast<const uintptr_t*>(vtbl + mac_distmatrix_rva::kGalObjVtblIsValidOffset);
    if (!fn_addr) return false;
    const auto fn = reinterpret_cast<GalObjIsValidVfn>(fn_addr);
    return fn(obj);
}

// ============================================================================
// 4-ary Min-Heap for L1/L2-Resident Dijkstra (Lexicographic on (dist, hops))
// ============================================================================
struct alignas(16) HeapNode {
    int64_t  dist;
    uint32_t node;
    uint16_t hops;
    uint16_t pad;
};
static_assert(sizeof(HeapNode) == 16, "HeapNode must be 16 bytes");

inline bool heap_less(const HeapNode& a, const HeapNode& b) noexcept {
    return (a.dist < b.dist) || (a.dist == b.dist && a.hops < b.hops);
}

class FourAryMinHeap {
public:
    void reserve(size_t cap) { data_.reserve(cap); }
    void clear() noexcept { data_.clear(); }
    bool empty() const noexcept { return data_.empty(); }

    inline void push(int64_t dist, uint32_t node, uint16_t hops) {
        size_t idx = data_.size();
        data_.push_back(HeapNode{dist, node, hops, 0});
        HeapNode* const arr = data_.data();
        const HeapNode item = arr[idx];
        while (idx > 0) {
            const size_t parent = (idx - 1u) >> 2;
            if (!heap_less(item, arr[parent])) break;
            arr[idx] = arr[parent];
            idx = parent;
        }
        arr[idx] = item;
    }

    inline HeapNode pop() noexcept {
        HeapNode* const arr = data_.data();
        const HeapNode top = arr[0];
        const size_t n = data_.size() - 1u;
        if (n == 0) {
            data_.pop_back();
            return top;
        }
        const HeapNode last = arr[n];
        data_.pop_back();

        size_t idx = 0;
        for (;;) {
            const size_t c0 = (idx << 2) + 1u;
            if (c0 >= n) break;

            size_t best = c0;
            const size_t end = (c0 + 4u < n) ? (c0 + 4u) : n;
            for (size_t c = c0 + 1u; c < end; ++c) {
                if (heap_less(arr[c], arr[best])) {
                    best = c;
                }
            }
            if (!heap_less(arr[best], last)) break;
            arr[idx] = arr[best];
            idx = best;
        }
        arr[idx] = last;
        return top;
    }

private:
    std::vector<HeapNode> data_;
};

// ============================================================================
// CSR Extraction & Validation from Live Stellaris arm64 Entity Pool
// ============================================================================
bool extract_and_validate_csr(
    const uint8_t*            pool,
    void*                     null_obj,
    int32_t                   M,
    const std::vector<void*>& systems,
    MacCsrGraph*              out_graph,
    uint32_t*                 out_active_systems,
    const char**              out_fail_reason)
{
    if (!out_graph || !out_fail_reason) return false;
    if (M <= 0 || static_cast<size_t>(M) != systems.size()) {
        *out_fail_reason = "invalid_systems_size";
        return false;
    }

    MacCsrGraph g{};
    g.num_nodes = M;
    g.row_ptr.assign(static_cast<size_t>(M) + 1u, 0u);
    g.is_endpoint.assign(static_cast<size_t>(M), 0u);

    uint32_t active_count = 0;
    size_t raw_edge_budget = 0;

    for (int32_t u = 0; u < M; ++u) {
        void* sys = systems[static_cast<size_t>(u)];
        if (!sys) continue;
        const auto* sys_bytes = static_cast<const uint8_t*>(sys);
        const int32_t raw_deg = *reinterpret_cast<const int32_t*>(
            sys_bytes + mac_distmatrix_rva::kGalObjHyperlanesCountOffset);
        if (raw_deg < 0) {
            *out_fail_reason = "negative_hyperlane_count";
            return false;
        }
        if (raw_deg > 0) {
            const void* edges_ptr = *reinterpret_cast<const void* const*>(
                sys_bytes + mac_distmatrix_rva::kGalObjHyperlanesDataOffset);
            if (!edges_ptr) {
                *out_fail_reason = "null_hyperlane_data";
                return false;
            }
            g.is_endpoint[static_cast<size_t>(u)] = 1u;
            ++active_count;
            raw_edge_budget += static_cast<size_t>(raw_deg);
        }
    }

    g.edges.reserve(raw_edge_budget);

    std::vector<MacCsrEdge> local_edges;
    local_edges.reserve(32);

    int64_t total_weight_sum = 0;

    for (int32_t u = 0; u < M; ++u) {
        g.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(g.edges.size());
        if (!g.is_endpoint[static_cast<size_t>(u)]) continue;

        const auto* sys_bytes = static_cast<const uint8_t*>(systems[static_cast<size_t>(u)]);
        const int32_t raw_deg = *reinterpret_cast<const int32_t*>(
            sys_bytes + mac_distmatrix_rva::kGalObjHyperlanesCountOffset);
        const auto* raw_edges = *reinterpret_cast<const uint8_t* const*>(
            sys_bytes + mac_distmatrix_rva::kGalObjHyperlanesDataOffset);

        local_edges.clear();
        for (int32_t k = 0; k < raw_deg; ++k) {
            const uint8_t* e = raw_edges + static_cast<size_t>(k) * mac_distmatrix_rva::kHyperlaneStride;
            const uint32_t target_handle = *reinterpret_cast<const uint32_t*>(
                e + mac_distmatrix_rva::kHyperlaneTargetHandleOffset);
            const int64_t weight = *reinterpret_cast<const int64_t*>(
                e + mac_distmatrix_rva::kHyperlaneWeightOffset);

            void* target_obj = resolve_galactic_object(pool, null_obj, target_handle);
            if (!target_obj) continue;

            // Match 0x005bdf04..0x005bdf18 verbatim:
            //   ldr w11, [x0, #8]; tbnz w11, #0xf, skip; and w10, w11, #0xffff; cmp w10, M; b.ge skip
            const uint32_t target_obj_handle = *reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(target_obj) + mac_distmatrix_rva::kGalObjHandleOffset);
            const int16_t tid16 = static_cast<int16_t>(target_obj_handle & 0xFFFFu);
            if (tid16 < 0 || static_cast<int32_t>(tid16) >= M) {
                continue;
            }
            const int32_t v = static_cast<int32_t>(tid16);

            if (systems[static_cast<size_t>(v)] != target_obj) {
                *out_fail_reason = "hyperlane_target_not_in_systems";
                return false;
            }
            if (weight < 0) {
                *out_fail_reason = "negative_edge_weight";
                return false;
            }
            if (v == u) {
                continue;
            }

            local_edges.push_back(MacCsrEdge{weight, static_cast<uint32_t>(v), 0u});
        }

        if (!local_edges.empty()) {
            std::sort(local_edges.begin(), local_edges.end(),
                      [](const MacCsrEdge& a, const MacCsrEdge& b) {
                          return (a.to < b.to) || (a.to == b.to && a.weight < b.weight);
                      });
            uint32_t prev_to = UINT32_MAX;
            for (const MacCsrEdge& e : local_edges) {
                if (e.to == prev_to) continue;
                prev_to = e.to;
                if (e.weight > kMaxSafeTotalWeight - total_weight_sum) {
                    *out_fail_reason = "edge_weight_overflow";
                    return false;
                }
                total_weight_sum += e.weight;
                g.edges.push_back(e);
            }
        }
    }
    g.row_ptr[static_cast<size_t>(M)] = static_cast<uint32_t>(g.edges.size());

    bool symmetric = true;
    for (int32_t u = 0; u < M && symmetric; ++u) {
        const uint32_t begin_u = g.row_ptr[static_cast<size_t>(u)];
        const uint32_t end_u   = g.row_ptr[static_cast<size_t>(u) + 1u];
        for (uint32_t ei = begin_u; ei < end_u; ++ei) {
            const uint32_t v = g.edges[ei].to;
            const int64_t  w = g.edges[ei].weight;
            const uint32_t begin_v = g.row_ptr[v];
            const uint32_t end_v   = g.row_ptr[v + 1u];
            bool found = false;
            for (uint32_t ej = begin_v; ej < end_v; ++ej) {
                if (g.edges[ej].to == static_cast<uint32_t>(u)) {
                    found = (g.edges[ej].weight == w);
                    break;
                }
                if (g.edges[ej].to > static_cast<uint32_t>(u)) break;
            }
            if (!found) {
                symmetric = false;
                break;
            }
        }
    }

    if (!symmetric) {
        *out_fail_reason = "asymmetric_hyperlanes";
        return false;
    }

    g.is_symmetric = true;
    *out_graph = std::move(g);
    if (out_active_systems) *out_active_systems = active_count;
    return true;
}

// ============================================================================
// Detour for RVA 0x005bc4ac (CGalacticDistanceCache::UpdateHyperlaneDistances)
// ============================================================================
void detour_recalc_galactic_distance_matrix(
    void*                           self_x0,
    const MacPdxArrayRaw<uint32_t>* system_ids_x1)
{
    const uint64_t t0 = read_ticks_now();
    g_dm.calls.fetch_add(1, std::memory_order_relaxed);

    auto invoke_fallback = [&](const char* reason) {
        g_dm.fallback_calls.fetch_add(1, std::memory_order_relaxed);
        set_fallback_reason(reason);
        dm_logf("MAC_DISTMATRIX fallback -> orig_fn (reason=%s)", reason);
        if (g_dm.orig_recalc_fn) {
            g_dm.orig_recalc_fn(self_x0, system_ids_x1);
        }
        const uint64_t dt_us = ticks_to_us(read_ticks_now() - t0);
        g_dm.last_us.store(dt_us, std::memory_order_relaxed);
        g_dm.total_us.fetch_add(dt_us, std::memory_order_relaxed);
    };

    const uintptr_t base = g_dm.exe_base;
    if (!base || !self_x0 || !system_ids_x1 || !system_ids_x1->data || system_ids_x1->size <= 0) {
        invoke_fallback("invalid_input_args");
        return;
    }

    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(
        base + mac_distmatrix_rva::kGlobalGalacticObjectPoolPtr);
    void* null_obj = *reinterpret_cast<void* const*>(
        base + mac_distmatrix_rva::kGlobalNullGalacticObjectPtr);
    const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(
        base + mac_distmatrix_rva::kGlobalGameStatePtr);
    if (!pool || !null_obj || !gs) {
        invoke_fallback("null_global_singleton");
        return;
    }

    const uint8_t* gal_mgr = *reinterpret_cast<const uint8_t* const*>(
        gs + mac_distmatrix_rva::kGameStateGalMgrOffset);
    if (!gal_mgr) {
        invoke_fallback("null_galactic_manager");
        return;
    }

    const int32_t max_id = *reinterpret_cast<const int32_t*>(pool + mac_distmatrix_rva::kPoolMaxIdOffset);
    const int32_t M      = max_id + 1;
    if (M < kMinFastPathSystems) {
        invoke_fallback("below_threshold_systems");
        return;
    }
    if (M > kMaxSafeSystems) {
        invoke_fallback("exceeds_max_safe_systems");
        return;
    }

    const int32_t gal_mgr_max_id = *reinterpret_cast<const int32_t*>(
        gal_mgr + mac_distmatrix_rva::kGalMgrMaxIdOffset);
    const int32_t bypass_arr_sz = gal_mgr_max_id + 1;
    if (bypass_arr_sz < M || bypass_arr_sz > kMaxSafeSystems) {
        invoke_fallback("bypass_array_size_mismatch");
        return;
    }

    // Step 1: Resolve valid CGalacticObject* pointers identically to 0x005bc5d0..0x005bc664
    std::vector<void*> systems(static_cast<size_t>(M), nullptr);
    const int32_t   num_handles = system_ids_x1->size;
    const uint32_t* handles     = system_ids_x1->data;
    for (int32_t i = 0; i < num_handles; ++i) {
        void* obj = resolve_galactic_object(pool, null_obj, handles[i]);
        if (galactic_object_is_valid(obj)) {
            const uint32_t id = (*reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(obj) + mac_distmatrix_rva::kGalObjHandleOffset)) & 0x00FFFFFFu;
            if (id < static_cast<uint32_t>(M)) {
                systems[id] = obj;
            }
        }
    }

    // Step 2: Build & validate flat CSR BEFORE mutating CGalacticDistanceCache
    MacCsrGraph graph{};
    uint32_t active_systems = 0;
    const char* fail_reason = "unknown";
    if (!extract_and_validate_mac_csr_from_pool(pool, null_obj, M, systems, &graph, &active_systems, &fail_reason)) {
        invoke_fallback(fail_reason);
        return;
    }

    // Step 3: Resize & sentinel-fill dist_mat (+0x18) and hop_mat (+0x48) using Stellaris's own
    // arm64 helpers (0x005bc948 and 0x005bcb68) so native allocator ownership is 100% preserved.
    auto* cache          = static_cast<MacGalacticDistanceCacheRaw*>(self_x0);
    auto* nearest_bypass = &cache->nearest_bypass;
    auto* dist_mat       = &cache->dist_mat;
    auto* hop_mat        = &cache->hop_mat;

    const auto fn_init_dist      = reinterpret_cast<InitResizeDistMatFn>(base + mac_distmatrix_rva::kFnInitResizeDistMatrix);
    const auto fn_init_hop       = reinterpret_cast<InitResizeHopMatFn>(base + mac_distmatrix_rva::kFnInitResizeHopMatrix);
    const auto fn_nearest_bypass = reinterpret_cast<ComputeNearestBypassFn>(base + mac_distmatrix_rva::kFnComputeNearestBypassDist);
    const auto fn_pdx_alloc      = reinterpret_cast<PdxAllocFn>(base + mac_distmatrix_rva::kFnPdxAlloc);

    // Distance matrix init (matches 0x005bc4fc..0x005bc52c verbatim)
    dist_mat->values.size      = 0;
    dist_mat->row_offsets.size = 0;
    const int64_t dist_sent    = mac_distmatrix_rva::kUnreachableDist;
    fn_init_dist(dist_mat, M, &dist_sent);

    // Hop matrix init (matches 0x005bc530..0x005bc554 verbatim)
    hop_mat->values.size      = 0;
    hop_mat->row_offsets.size = 0;
    const uint16_t hop_sent   = mac_distmatrix_rva::kUnreachableHops;
    fn_init_hop(hop_mat, M, &hop_sent);

    // Step 4: Parallel Flat-CSR All-Pairs Shortest Path Solve on Firestorm P-cores
    MacCsrSolveMetrics metrics{};
    if (dist_mat->values.size > 0 && dist_mat->values.data && hop_mat->values.data && dist_mat->row_offsets.data) {
        solve_mac_apsp_csr_parallel(
            graph,
            dist_mat->row_offsets.data,
            dist_mat->values.data,
            hop_mat->values.data,
            g_dm.worker_threads,
            &metrics);
    }

    // Step 5: Grow nearest_bypass (+0x00) identically to 0x005bc78c..0x005bc7ec and invoke 0x005bcd84
    const int32_t old_bp_sz = nearest_bypass->size;
    if (old_bp_sz <= gal_mgr_max_id && nearest_bypass->capacity <= gal_mgr_max_id) {
        const int32_t grown   = static_cast<int32_t>(static_cast<float>(nearest_bypass->capacity) * 1.5f);
        const int32_t new_cap = (grown > bypass_arr_sz) ? grown : bypass_arr_sz;
        auto* new_buf = static_cast<int64_t*>(fn_pdx_alloc(static_cast<size_t>(new_cap) * sizeof(int64_t)));
        if (old_bp_sz > 0 && nearest_bypass->data) {
            std::memcpy(new_buf, nearest_bypass->data, static_cast<size_t>(old_bp_sz) * sizeof(int64_t));
        }
        if (nearest_bypass->vtable) {
            const auto* vtbl_bytes = static_cast<const uint8_t*>(nearest_bypass->vtable);
            const auto fn_free_old = *reinterpret_cast<const PdxArrayFreeBufVfn*>(vtbl_bytes + 0x20u);
            if (fn_free_old) {
                fn_free_old(nearest_bypass);
            }
        }
        nearest_bypass->data     = new_buf;
        nearest_bypass->capacity = new_cap;
    }
    nearest_bypass->size = bypass_arr_sz;

    MacPdxPreallocArrayRaw<void*> systems_view{};
    systems_view.vtable       = reinterpret_cast<void*>(base + mac_distmatrix_rva::kGlobalPreallocPtrArrVtable);
    systems_view.data         = systems.data();
    systems_view.capacity     = M;
    systems_view.size         = M;
    systems_view.prealloc_buf = systems.data();
    systems_view.is_prealloc  = 1u;
    fn_nearest_bypass(&systems_view, dist_mat, nearest_bypass->data);

    // Step 6: Record fast-path telemetry
    const uint64_t dt_us = ticks_to_us(read_ticks_now() - t0);
    g_dm.fast_calls.fetch_add(1, std::memory_order_relaxed);
    g_dm.last_us.store(dt_us, std::memory_order_relaxed);
    g_dm.total_us.fetch_add(dt_us, std::memory_order_relaxed);
    g_dm.last_num_systems.store(static_cast<uint32_t>(M), std::memory_order_relaxed);
    g_dm.last_active_systems.store(active_systems, std::memory_order_relaxed);
    g_dm.last_num_edges.store(static_cast<uint32_t>(graph.edges.size()), std::memory_order_relaxed);
    g_dm.last_num_components.store(metrics.num_components, std::memory_order_relaxed);

    dm_logf("MAC_DISTMATRIX fast solve complete: M=%d active=%u directed_edges=%zu components=%u threads=%u time=%.2f ms",
            M,
            active_systems,
            graph.edges.size(),
            metrics.num_components,
            metrics.threads_used,
            static_cast<double>(dt_us) / 1000.0);

    // Step 7 (Optional): Live Byte-Exact Shadow Verification against vanilla orig_fn (0x005bc4ac)
    if (g_dm.verify_limit > 0 && g_dm.orig_recalc_fn) {
        uint64_t prev_started = g_dm.verify_calls_started.load(std::memory_order_acquire);
        bool should_verify = false;
        while (prev_started < g_dm.verify_limit) {
            if (g_dm.verify_calls_started.compare_exchange_weak(
                    prev_started, prev_started + 1ULL, std::memory_order_acq_rel, std::memory_order_acquire)) {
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

            dm_logf("MAC_DISTMATRIX VERIFY #%llu: invoking vanilla orig_fn(0x005bc4ac) for byte-exact shadow check "
                    "(M=%d, pairs=%d, bypass=%d)...",
                    static_cast<unsigned long long>(verify_idx), M, f_dval_sz, f_byp_sz);

            const uint64_t tv0 = read_ticks_now();
            g_dm.orig_recalc_fn(self_x0, system_ids_x1);
            const uint64_t van_us = ticks_to_us(read_ticks_now() - tv0);

            std::vector<MacDistMatrixMismatchSample> samples;
            const MacDistMatrixVerifyReport rep = compare_mac_distmatrix_snapshots(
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

            dm_logf("MAC_DISTMATRIX VERIFY [%s] #%llu: pairs=%llu bypass=%llu dist_mismatches=%llu "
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
                const char* kind_str = (m.kind == MacDistMatrixMismatchSample::Kind::Dist)
                    ? "dist"
                    : ((m.kind == MacDistMatrixMismatchSample::Kind::Hop) ? "hop" : "bypass");
                dm_logf("MAC_DISTMATRIX VERIFY MISMATCH [%s] #%zu: u=%d v=%d fast=%lld vanilla=%lld",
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
// Public Solver & Verification Implementations
// ============================================================================

bool extract_and_validate_mac_csr_from_pool(
    const uint8_t*            pool,
    void*                     null_obj,
    int32_t                   num_nodes,
    const std::vector<void*>& systems,
    MacCsrGraph*              out_graph,
    uint32_t*                 out_active_systems,
    const char**              out_fail_reason)
{
    return extract_and_validate_csr(
        pool, null_obj, num_nodes, systems, out_graph, out_active_systems, out_fail_reason);
}

uint32_t build_mac_triangular_row_offsets(int32_t num_nodes, uint32_t* out_row_offsets) {
    if (num_nodes <= 1) return 0u;
    const uint32_t rows = static_cast<uint32_t>(num_nodes - 1);
    uint32_t acc = 0u;
    for (uint32_t r = 0u; r < rows; ++r) {
        if (out_row_offsets) {
            out_row_offsets[r] = acc;
        }
        acc += (rows - r);
    }
    return acc;
}

bool solve_mac_apsp_csr_parallel(
    const MacCsrGraph&  graph,
    const uint32_t*     row_offsets,
    int64_t*            dist_values,
    uint16_t*           hop_values,
    uint32_t            requested_threads,
    MacCsrSolveMetrics* out_metrics)
{
    const int32_t M = graph.num_nodes;
    if (M <= 1) {
        if (out_metrics) *out_metrics = MacCsrSolveMetrics{};
        return true;
    }
    if (!row_offsets || !dist_values || !hop_values) return false;
    if (!graph.is_symmetric) return false;
    if (static_cast<int32_t>(graph.row_ptr.size()) != M + 1) return false;
    if (static_cast<int32_t>(graph.is_endpoint.size()) != M) return false;

    // 1. O(M + E) Connected Components BFS
    std::vector<int32_t> comp_id(static_cast<size_t>(M), -1);
    std::vector<int32_t> comp_size;
    std::vector<int32_t> bfs_q;
    bfs_q.reserve(static_cast<size_t>(M));

    const uint32_t*   const row_ptr     = graph.row_ptr.data();
    const MacCsrEdge* const edges       = graph.edges.data();
    const uint8_t*    const is_endpoint = graph.is_endpoint.data();

    for (int32_t start = 0; start < M; ++start) {
        if (comp_id[static_cast<size_t>(start)] != -1) continue;
        if (!is_endpoint[static_cast<size_t>(start)]) continue;

        const int32_t cid = static_cast<int32_t>(comp_size.size());
        bfs_q.clear();
        bfs_q.push_back(start);
        comp_id[static_cast<size_t>(start)] = cid;

        size_t head = 0;
        while (head < bfs_q.size()) {
            const int32_t u = bfs_q[head++];
            const uint32_t e0 = row_ptr[static_cast<size_t>(u)];
            const uint32_t e1 = row_ptr[static_cast<size_t>(u) + 1u];
            for (uint32_t ei = e0; ei < e1; ++ei) {
                const int32_t v = static_cast<int32_t>(edges[ei].to);
                if (comp_id[static_cast<size_t>(v)] == -1) {
                    comp_id[static_cast<size_t>(v)] = cid;
                    bfs_q.push_back(v);
                }
            }
        }
        comp_size.push_back(static_cast<int32_t>(bfs_q.size()));
    }

    const uint32_t num_components = static_cast<uint32_t>(comp_size.size());

    // 2. Count active endpoints v > u in the same component for early-stop SSSP
    std::vector<int32_t> rem_targets_gt_u(static_cast<size_t>(M), 0);
    std::vector<int32_t> comp_seen_after(num_components, 0);
    std::vector<int32_t> active_sources;
    active_sources.reserve(static_cast<size_t>(M));

    for (int32_t u = M - 1; u >= 0; --u) {
        if (!is_endpoint[static_cast<size_t>(u)]) continue;
        const int32_t cid = comp_id[static_cast<size_t>(u)];
        if (cid < 0) continue;
        const int32_t rem = comp_seen_after[static_cast<size_t>(cid)];
        rem_targets_gt_u[static_cast<size_t>(u)] = rem;
        comp_seen_after[static_cast<size_t>(cid)] = rem + 1;
        if (rem > 0) {
            active_sources.push_back(u);
        }
    }

    std::reverse(active_sources.begin(), active_sources.end());
    const int32_t num_sources = static_cast<int32_t>(active_sources.size());

    if (num_sources == 0) {
        if (out_metrics) {
            out_metrics->num_components = num_components;
            out_metrics->sources_solved = 0;
            out_metrics->threads_used   = 1;
        }
        return true;
    }

    uint32_t num_threads = requested_threads;
    if (num_threads == 0) {
        num_threads = std::thread::hardware_concurrency();
        if (num_threads == 0) num_threads = 1;
    }
    if (num_threads > 32u) num_threads = 32u;
    if (static_cast<int32_t>(num_threads) > num_sources) {
        num_threads = static_cast<uint32_t>(num_sources);
    }
    if (num_threads == 0) num_threads = 1u;

    constexpr int32_t kChunkSize = 8;
    AlignedWorkCursor cursor{};

    struct alignas(kAppleCacheLine) WorkerLocalScratch {
        std::vector<int64_t>  dist;
        std::vector<uint16_t> hops;
        std::vector<uint32_t> seen_gen;
        std::vector<int32_t>  sparse_targets;
        FourAryMinHeap        heap;
        uint32_t              gen = 0u;
    };

    auto run_worker = [&](bool is_spawned_thread) {
#if defined(__APPLE__)
        if (is_spawned_thread) {
            // Steer workers onto Firestorm/Avalanche P-cores without starving Metal GCD queues
            (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
        }
#else
        (void)is_spawned_thread;
#endif
        // Per-thread scratch (~70 KB @ 5k stars: fits inside M1 Pro's 128 KB L1D / 24 MB P-cluster L2!)
        WorkerLocalScratch loc{};
        loc.dist.assign(static_cast<size_t>(M), 0);
        loc.hops.assign(static_cast<size_t>(M), 0u);
        loc.seen_gen.assign(static_cast<size_t>(M), 0u);
        loc.heap.reserve(static_cast<size_t>(M));
        loc.sparse_targets.reserve(256);

        for (;;) {
            const int32_t start_idx = cursor.value.fetch_add(kChunkSize, std::memory_order_acq_rel);
            if (start_idx >= num_sources) break;
            const int32_t end_idx = (start_idx + kChunkSize < num_sources)
                ? (start_idx + kChunkSize) : num_sources;

            for (int32_t si = start_idx; si < end_idx; ++si) {
                const int32_t src = active_sources[static_cast<size_t>(si)];
                const int32_t cid = comp_id[static_cast<size_t>(src)];
                int32_t remaining = rem_targets_gt_u[static_cast<size_t>(src)];
                const int32_t row_len = M - 1 - src;
                const bool use_sparse_write = (comp_size[static_cast<size_t>(cid)] * 4 < row_len);

                ++loc.gen;
                if (loc.gen == 0u) {
                    std::fill(loc.seen_gen.begin(), loc.seen_gen.end(), 0u);
                    loc.gen = 1u;
                }
                const uint32_t gen = loc.gen;

                loc.heap.clear();
                if (use_sparse_write) {
                    loc.sparse_targets.clear();
                }

                uint32_t* const seen = loc.seen_gen.data();
                int64_t*  const dist = loc.dist.data();
                uint16_t* const hops = loc.hops.data();

                seen[static_cast<size_t>(src)] = gen;
                dist[static_cast<size_t>(src)] = 0;
                hops[static_cast<size_t>(src)] = 0u;
                loc.heap.push(0, static_cast<uint32_t>(src), 0u);

                while (!loc.heap.empty()) {
                    const HeapNode cur = loc.heap.pop();
                    const uint32_t u = cur.node;
                    if (cur.dist != dist[u] || cur.hops != hops[u]) {
                        continue;
                    }

                    if (static_cast<int32_t>(u) > src && is_endpoint[u]) {
                        if (use_sparse_write) {
                            loc.sparse_targets.push_back(static_cast<int32_t>(u));
                        }
                        --remaining;
                        if (remaining == 0) {
                            break;
                        }
                    }

                    const uint32_t nh32 = static_cast<uint32_t>(cur.hops) + 1u;
                    if (nh32 >= mac_distmatrix_rva::kUnreachableHops) {
                        continue;
                    }
                    const uint16_t nh = static_cast<uint16_t>(nh32);
                    const uint32_t e0 = row_ptr[u];
                    const uint32_t e1 = row_ptr[u + 1u];
                    const int64_t  du = cur.dist;

                    for (uint32_t ei = e0; ei < e1; ++ei) {
                        const uint32_t v  = edges[ei].to;
                        const int64_t  nd = du + edges[ei].weight;
                        if (seen[v] != gen) {
                            seen[v] = gen;
                            dist[v] = nd;
                            hops[v] = nh;
                            loc.heap.push(nd, v, nh);
                        } else {
                            const int64_t old_d = dist[v];
                            if (nd < old_d || (nd == old_d && nh < hops[v])) {
                                dist[v] = nd;
                                hops[v] = nh;
                                loc.heap.push(nd, v, nh);
                            }
                        }
                    }
                }

                // Write disjoint upper-triangular row slice [row_base .. row_base + (M - 1 - src) - 1]
                const size_t row_base = static_cast<size_t>(row_offsets[static_cast<size_t>(src)]);
                int64_t*  const out_d = dist_values + row_base;
                uint16_t* const out_h = hop_values  + row_base;

                if (use_sparse_write) {
                    for (const int32_t v : loc.sparse_targets) {
                        const size_t col = static_cast<size_t>(v - src - 1);
                        out_d[col] = dist[static_cast<size_t>(v)];
                        out_h[col] = hops[static_cast<size_t>(v)];
                    }
                } else {
                    const int32_t offset = src + 1;
                    for (int32_t v = offset; v < M; ++v) {
                        if (seen[static_cast<size_t>(v)] == gen && is_endpoint[static_cast<size_t>(v)]) {
                            const size_t col = static_cast<size_t>(v - offset);
                            out_d[col] = dist[static_cast<size_t>(v)];
                            out_h[col] = hops[static_cast<size_t>(v)];
                        }
                    }
                }
            }
        }
    };

    if (num_threads == 1u) {
        run_worker(false);
    } else {
        std::vector<std::thread> workers;
        workers.reserve(num_threads - 1u);
        for (uint32_t t = 1u; t < num_threads; ++t) {
            workers.emplace_back(run_worker, true);
        }
        run_worker(false);
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }
    }

    if (out_metrics) {
        out_metrics->num_components = num_components;
        out_metrics->sources_solved = static_cast<uint32_t>(num_sources);
        out_metrics->threads_used   = num_threads;
    }
    return true;
}

uint64_t parse_mac_distmatrix_verify_limit(const char* value) {
    if (!value || value[0] == '\0') return 0ULL;
    if (ascii_strcasecmp(value, "0") == 0 ||
        ascii_strcasecmp(value, "false") == 0 ||
        ascii_strcasecmp(value, "off") == 0) {
        return 0ULL;
    }
    if (ascii_strcasecmp(value, "all") == 0) {
        return (std::numeric_limits<uint64_t>::max)();
    }
    if (ascii_strcasecmp(value, "1") == 0 ||
        ascii_strcasecmp(value, "true") == 0 ||
        ascii_strcasecmp(value, "on") == 0 ||
        ascii_strcasecmp(value, "first") == 0) {
        return 1ULL;
    }
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(value, &end, 10);
    if (end != value && *end == '\0') {
        return static_cast<uint64_t>(parsed);
    }
    return 0ULL;
}

MacDistMatrixVerifyReport compare_mac_distmatrix_snapshots(
    int32_t                                   num_nodes,
    const uint32_t*                           fast_dist_row_offsets,
    int32_t                                   fast_dist_row_offsets_size,
    const int64_t*                            fast_dists,
    int32_t                                   fast_dists_size,
    const uint32_t*                           fast_hop_row_offsets,
    int32_t                                   fast_hop_row_offsets_size,
    const uint16_t*                           fast_hops,
    int32_t                                   fast_hops_size,
    const int64_t*                            fast_bypass,
    int32_t                                   fast_bypass_size,
    const uint32_t*                           van_dist_row_offsets,
    int32_t                                   van_dist_row_offsets_size,
    const int64_t*                            van_dists,
    int32_t                                   van_dists_size,
    const uint32_t*                           van_hop_row_offsets,
    int32_t                                   van_hop_row_offsets_size,
    const uint16_t*                           van_hops,
    int32_t                                   van_hops_size,
    const int64_t*                            van_bypass,
    int32_t                                   van_bypass_size,
    std::vector<MacDistMatrixMismatchSample>* out_samples,
    size_t                                    max_samples_per_kind)
{
    MacDistMatrixVerifyReport rep{};
    if (out_samples) out_samples->clear();

    if (fast_dist_row_offsets_size != van_dist_row_offsets_size ||
        fast_hop_row_offsets_size  != van_hop_row_offsets_size  ||
        fast_dists_size            != van_dists_size            ||
        fast_hops_size             != van_hops_size             ||
        fast_bypass_size           != van_bypass_size) {
        rep.size_mismatch = true;
    }

    const int32_t common_doff = (std::min)(fast_dist_row_offsets_size, van_dist_row_offsets_size);
    if (common_doff > 0) {
        if (!fast_dist_row_offsets || !van_dist_row_offsets ||
            std::memcmp(fast_dist_row_offsets, van_dist_row_offsets,
                        static_cast<size_t>(common_doff) * sizeof(uint32_t)) != 0) {
            rep.row_offset_mismatch = true;
        }
    }
    const int32_t common_hoff = (std::min)(fast_hop_row_offsets_size, van_hop_row_offsets_size);
    if (common_hoff > 0) {
        if (!fast_hop_row_offsets || !van_hop_row_offsets ||
            std::memcmp(fast_hop_row_offsets, van_hop_row_offsets,
                        static_cast<size_t>(common_hoff) * sizeof(uint32_t)) != 0) {
            rep.row_offset_mismatch = true;
        }
    }

    size_t dist_samples_logged   = 0;
    size_t hop_samples_logged    = 0;
    size_t bypass_samples_logged = 0;

    const int32_t common_dists = (std::min)(fast_dists_size, van_dists_size);
    const int32_t common_hops  = (std::min)(fast_hops_size,  van_hops_size);
    const uint32_t* ref_off    = van_dist_row_offsets ? van_dist_row_offsets : fast_dist_row_offsets;
    const int32_t rows         = (num_nodes > 1) ? (std::min)(num_nodes - 1, common_doff) : 0;

    if (ref_off && rows > 0) {
        for (int32_t u = 0; u < rows; ++u) {
            const uint32_t base = ref_off[static_cast<size_t>(u)];
            for (int32_t v = u + 1; v < num_nodes; ++v) {
                const uint32_t idx = base + static_cast<uint32_t>(v - u - 1);
                if (static_cast<int32_t>(idx) < common_dists && fast_dists && van_dists) {
                    ++rep.total_pairs_checked;
                    if (fast_dists[idx] != van_dists[idx]) {
                        ++rep.dist_mismatches;
                        if (out_samples && dist_samples_logged < max_samples_per_kind) {
                            out_samples->push_back(MacDistMatrixMismatchSample{
                                MacDistMatrixMismatchSample::Kind::Dist, u, v, fast_dists[idx], van_dists[idx]});
                            ++dist_samples_logged;
                        }
                    }
                }
                if (static_cast<int32_t>(idx) < common_hops && fast_hops && van_hops) {
                    if (fast_hops[idx] != van_hops[idx]) {
                        ++rep.hop_mismatches;
                        if (out_samples && hop_samples_logged < max_samples_per_kind) {
                            out_samples->push_back(MacDistMatrixMismatchSample{
                                MacDistMatrixMismatchSample::Kind::Hop, u, v,
                                static_cast<int64_t>(fast_hops[idx]), static_cast<int64_t>(van_hops[idx])});
                            ++hop_samples_logged;
                        }
                    }
                }
            }
        }
    }

    if (fast_dists_size != van_dists_size) {
        const int64_t diff = static_cast<int64_t>(fast_dists_size) - static_cast<int64_t>(van_dists_size);
        rep.dist_mismatches += static_cast<uint64_t>(diff < 0 ? -diff : diff);
    }
    if (fast_hops_size != van_hops_size) {
        const int64_t diff = static_cast<int64_t>(fast_hops_size) - static_cast<int64_t>(van_hops_size);
        rep.hop_mismatches += static_cast<uint64_t>(diff < 0 ? -diff : diff);
    }

    const int32_t common_bypass = (std::min)(fast_bypass_size, van_bypass_size);
    if (common_bypass > 0 && fast_bypass && van_bypass) {
        for (int32_t u = 0; u < common_bypass; ++u) {
            ++rep.total_bypass_checked;
            if (fast_bypass[u] != van_bypass[u]) {
                ++rep.bypass_mismatches;
                if (out_samples && bypass_samples_logged < max_samples_per_kind) {
                    out_samples->push_back(MacDistMatrixMismatchSample{
                        MacDistMatrixMismatchSample::Kind::Bypass, u, -1, fast_bypass[u], van_bypass[u]});
                    ++bypass_samples_logged;
                }
            }
        }
    }
    if (fast_bypass_size != van_bypass_size) {
        const int64_t diff = static_cast<int64_t>(fast_bypass_size) - static_cast<int64_t>(van_bypass_size);
        rep.bypass_mismatches += static_cast<uint64_t>(diff < 0 ? -diff : diff);
    }

    return rep;
}

const MacDistMatrixHookSpec* get_mac_distmatrix_hook_specs(size_t* out_count) {
    if (out_count) *out_count = sizeof(kMacDistMatrixHookSpecs) / sizeof(kMacDistMatrixHookSpecs[0]);
    return kMacDistMatrixHookSpecs;
}

MacDistMatrixStatsSnapshot get_opt_mac_distmatrix_stats() {
    MacDistMatrixStatsSnapshot snap{};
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
    {
        std::lock_guard<std::mutex> lk(g_dm.reason_mtx);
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

MacModuleStatus init_opt_mac_distmatrix(const MacContext& ctx) {
    MacModuleStatus res{};
    res.name = "opt_mac_distmatrix";

    g_dm.exe_base     = ctx.exe_base;
    g_dm.log_fn       = ctx.log_fn;
    g_dm.cntfrq_hz    = (ctx.topo.cntfrq_hz > 0) ? ctx.topo.cntfrq_hz : 24000000ULL;
    g_dm.enabled      = mac_env_bool("MTS_OPT_DISTMATRIX", true);
    g_dm.verify_limit = parse_mac_distmatrix_verify_limit(std::getenv("MTS_DISTMATRIX_VERIFY"));

    if (!g_dm.enabled) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.detail, sizeof(res.detail), "disabled (MTS_OPT_DISTMATRIX=0)");
        return res;
    }

    // Size worker threads strictly to physical P-cores (`ctx.topo.p_cores`, e.g. 8 on M1 Pro)
    // unless overridden by MTS_DISTMATRIX_THREADS, preventing straggler spill onto E-cores.
    const int env_threads = mac_env_int("MTS_DISTMATRIX_THREADS", 0);
    uint32_t threads = 0;
    if (env_threads > 0) {
        threads = static_cast<uint32_t>(env_threads);
    } else if (ctx.topo.p_cores > 0) {
        threads = ctx.topo.p_cores;
    } else if (ctx.topo.total_cores > 0) {
        threads = ctx.topo.total_cores;
    } else {
        threads = std::thread::hardware_concurrency();
    }
    if (threads == 0) threads = 1u;
    if (threads > 32u) threads = 32u;
    g_dm.worker_threads = threads;

    res.enabled = true;
    const auto& spec = kMacDistMatrixHookSpecs[0];
    void* orig_tramp = nullptr;

    const bool ok = (ctx.install_detour != nullptr) &&
        ctx.install_detour(
            spec.name,
            ctx.exe_base + spec.rva,
            spec.expected_sig,
            reinterpret_cast<void*>(&detour_recalc_galactic_distance_matrix),
            &orig_tramp);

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
        std::snprintf(res.detail, sizeof(res.detail),
                      "hooked 0x%08lx (%s), p_threads=%u, verify=%s",
                      static_cast<unsigned long>(spec.rva), spec.name, g_dm.worker_threads, vmode);
    } else {
        g_dm.installed    = false;
        g_dm.hooks_ok     = 0;
        g_dm.hooks_failed = 1;
        res.installed     = false;
        res.hooks_ok      = 0;
        res.hooks_failed  = 1;
        std::snprintf(res.detail, sizeof(res.detail),
                      "FAILED to hook 0x%08lx (%s)",
                      static_cast<unsigned long>(spec.rva), spec.name);
    }
    return res;
}

void shutdown_opt_mac_distmatrix() {
    g_dm.installed      = false;
    g_dm.orig_recalc_fn = nullptr;
}

} // namespace mts::mac
