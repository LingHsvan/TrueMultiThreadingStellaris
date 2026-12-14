#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_ai.h"
#include "pal/pal_env.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <memory>
#include <thread>
#include <vector>

namespace mts {

// ============================================================================
// Verified 12-Byte Function Prologues (Stellaris Corona Borealis v4.6.2 / 9281)
// ============================================================================
namespace {

constexpr uint8_t kSigGetBypassDistWeighted[12]  = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigGetBypassDistHops[12]      = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigGetBypassDistAlwaysBp[12]  = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigComputeNearestBypass[12]   = {0x4c,0x89,0x44,0x24,0x18,0x48,0x89,0x54,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigAiParallelDispatchTptN[12] = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x56,0x57};
constexpr uint8_t kSigAiParallelDispatchTpt1[12] = {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55};
constexpr uint8_t kSigDiploParallelChunk[12]     = {0x48,0x89,0x4c,0x24,0x08,0x53,0x55,0x56,0x57,0x41,0x54,0x41};

constexpr AiHookVerifyEntry kAiVerifyTable[] = {
    { "GetBypassDistWeighted",  ai_rva::kGetBypassDistWeighted,  kSigGetBypassDistWeighted,  sizeof(kSigGetBypassDistWeighted),  false },
    { "GetBypassDistHops",      ai_rva::kGetBypassDistHops,      kSigGetBypassDistHops,      sizeof(kSigGetBypassDistHops),      false },
    { "GetBypassDistAlwaysBp",  ai_rva::kGetBypassDistAlwaysBp,  kSigGetBypassDistAlwaysBp,  sizeof(kSigGetBypassDistAlwaysBp),  false },
    { "ComputeNearestBypass",   ai_rva::kComputeNearestBypass,   kSigComputeNearestBypass,   sizeof(kSigComputeNearestBypass),   false },
    { "AiParallelDispatchTptN", ai_rva::kAiParallelDispatchTptN, kSigAiParallelDispatchTptN, sizeof(kSigAiParallelDispatchTptN), false },
    { "AiParallelDispatchTpt1", ai_rva::kAiParallelDispatchTpt1, kSigAiParallelDispatchTpt1, sizeof(kSigAiParallelDispatchTpt1), false },
    { "DiploParallelChunk",     ai_rva::kDiploParallelChunk,     kSigDiploParallelChunk,     sizeof(kSigDiploParallelChunk),     false },
};

constexpr size_t   kTebTlsSlotsOffset = 0x1480u;
constexpr uint32_t kMaxAiThreads      = 256u;
constexpr uint32_t kMaxCountrySlots   = 2048u;

static bool probe_fast_teb_tls(DWORD idx) {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) {
        return false;
    }
    constexpr uintptr_t kSentinel = 0x5A5A13572468A5A5ULL;
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    return check == kSentinel;
}

static inline uint64_t fnv1a_mix_u64(uint64_t h, uint64_t v) noexcept {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

static inline bool lex_less(int64_t d1, uint32_t h1, int64_t d2, uint32_t h2) noexcept {
    return (d1 < d2) || (d1 == d2 && h1 < h2);
}

static inline double qpc_elapsed_ms(int64_t t0, int64_t t1, int64_t freq) noexcept {
    if (freq <= 0 || t1 <= t0) {
        return 0.0;
    }
    return static_cast<double>(t1 - t0) * 1000.0 / static_cast<double>(freq);
}

static inline int64_t read_qpc_i64() noexcept {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

} // namespace

// ============================================================================
// Pure, Unit-Testable Core Implementations (shared with macOS)
// ============================================================================

#include "kernels/ai_kernel.inl"

size_t get_ai_verify_table(const AiHookVerifyEntry** out_entries) {
    if (out_entries) {
        *out_entries = kAiVerifyTable;
    }
    return sizeof(kAiVerifyTable) / sizeof(kAiVerifyTable[0]);
}

// ============================================================================
// Production Runtime State & Detours
// ============================================================================
namespace {

using GetBypassDistFn        = AiDistResult*(__fastcall*)(void* country, AiDistResult* out, void* src, void* dst);
using ComputeNearestBypassFn = void(__fastcall*)(void*, void*, void*);
using AiParallelTptNFn       = void(__fastcall*)(void** arr_ptr, int32_t begin, int32_t end, int32_t mode);
using AiParallelTpt1Fn       = void(__fastcall*)(void* pfor_ctx, void** arr_ptr);
using DiploParallelChunkFn   = void(__fastcall*)(void* ctx, void* range);

// Verified 32-byte stack descriptor passed to 0x00c9a6e0 (`ParallelFor_Tpt1`) from 0x00c9a51c..0x00c9a5bd:
//   +0x00: CPdxTaskPool* task_pool  ([pool + 0x6c8] == normal_worker_count)
//   +0x08: int32_t       prio       (1 = Normal)
//   +0x0c: int32_t       begin      (0)
//   +0x10: int32_t       end        (country count)
//   +0x14: int32_t       max_tasks  (vanilla sets normal_worker_count + 1)
//   +0x18: int32_t       grain_size (1)
//   +0x1c: int32_t       mode       (3)
struct AiParallelForCtx32 {
    void*   task_pool;
    int32_t prio;
    int32_t begin;
    int32_t end;
    int32_t max_tasks;
    int32_t grain_size;
    int32_t mode;
};
static_assert(sizeof(AiParallelForCtx32) == 32, "AiParallelForCtx32 must be 32 bytes");

struct SharedSnapshotPoolEntry {
    uint64_t                                     graph_epoch  = 0;
    uint64_t                                     bypass_hash  = 0;
    bool                                         allow_always = false;
    std::vector<uint32_t>                        sorted_ub;
    std::shared_ptr<const CountryBypassSnapshot> snap;
};

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) CountryPortalSlot {
    SRWLOCK                                      lock            = SRWLOCK_INIT;
    std::atomic<const CountryBypassSnapshot*>    snap_standard   { nullptr };
    std::atomic<const CountryBypassSnapshot*>    snap_always_bp  { nullptr };
    std::atomic<uint64_t>                        tick_gen_std    { 0u };
    std::atomic<uint64_t>                        tick_gen_always { 0u };
    std::shared_ptr<const CountryBypassSnapshot> owned_standard;
    std::shared_ptr<const CountryBypassSnapshot> owned_always_bp;
};

struct AiRuntimeState {
    bool      enabled          = false;
    bool      installed        = false;
    bool      bypass_dist_on   = false;
    bool      lpt_on           = false;
    bool      opinion_tls_on   = false;
    uintptr_t exe_base         = 0;
    uint32_t  physical_cores   = 0;
    MtLogFn   log_fn           = nullptr;
    int64_t   qpc_freq         = 1;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;

    // Win32 TLS for zero-contention per-thread AiThreadCache (no C++ thread_local!)
    DWORD          tls_idx      = TLS_OUT_OF_INDEXES;
    bool           fast_teb_tls = false;
    volatile LONG  thread_count = 0;
    AiThreadCache* threads      = nullptr;

    // Topology & immutable snapshot lifecycle
    std::atomic<uint64_t>              topology_epoch   { 1u };
    std::atomic<uint64_t>              ai_tick_gen      { 0u };
    std::atomic<uint32_t>              in_update_ai     { 0u };
    std::atomic<uint64_t>              tls_cache_gen    { 1u };
    std::atomic<GalaxyHyperlaneGraph*> active_graph     { nullptr };
    SRWLOCK                            graph_build_lock = SRWLOCK_INIT;

    // Cross-country shared snapshot deduplication pool (62 open-border countries share 1 CSR!)
    SRWLOCK                              shared_snap_lock  = SRWLOCK_INIT;
    uint64_t                             shared_pool_epoch = 0;
    std::vector<SharedSnapshotPoolEntry> shared_snap_pool;

    // Retired immutable snapshots freed ONLY at single-threaded UpdateAI entry or shutdown (0 UAF!)
    SRWLOCK                                                   retire_lock = SRWLOCK_INIT;
    std::vector<GalaxyHyperlaneGraph*>                        retired_graphs;
    std::vector<std::shared_ptr<const CountryBypassSnapshot>> retired_country_snaps;

    CountryPortalSlot country_slots[kMaxCountrySlots];

    // Global telemetry (updated on rare slow paths)
    std::atomic<uint64_t> graph_builds                { 0u };
    std::atomic<int64_t>  graph_build_qpc_total       { 0 };
    std::atomic<uint32_t> last_num_nodes              { 0u };
    std::atomic<uint32_t> last_num_global_portals     { 0u };
    std::atomic<uint64_t> country_matrix_builds       { 0u };
    std::atomic<uint64_t> country_snap_dedup_hits     { 0u };
    std::atomic<uint64_t> country_snap_unsupported    { 0u };
    std::atomic<uint64_t> lpt_dispatches              { 0u };
    std::atomic<uint64_t> lpt_countries_sorted        { 0u };
    std::atomic<uint64_t> tpt1_worker_only_dispatches { 0u };

    // Shadow verification (MTS_AI_VERIFY)
    uint64_t              verify_limit      = 0u;
    std::atomic<uint64_t> verify_checked    { 0u };
    std::atomic<uint64_t> verify_mismatches { 0u };
    std::atomic<uint32_t> verify_logged     { 0u };

    // Original trampolines
    GetBypassDistFn        orig_dist_weighted  = nullptr;
    GetBypassDistFn        orig_dist_hops      = nullptr;
    GetBypassDistFn        orig_dist_alwaysbp  = nullptr;
    ComputeNearestBypassFn orig_nearest_bypass = nullptr;
    AiParallelTptNFn       orig_ai_tptn        = nullptr;
    AiParallelTpt1Fn       orig_ai_tpt1        = nullptr;
    DiploParallelChunkFn   orig_diplo_chunk    = nullptr;
};
#pragma warning(pop)

AiRuntimeState g_ai{};

static inline AiThreadCache* get_ai_tls_fast() noexcept {
    if (g_ai.fast_teb_tls) {
        return reinterpret_cast<AiThreadCache*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_ai.tls_idx * 8u)));
    }
    if (g_ai.tls_idx == TLS_OUT_OF_INDEXES) {
        return nullptr;
    }
    const DWORD gle = GetLastError();
    auto* tc = static_cast<AiThreadCache*>(TlsGetValue(g_ai.tls_idx));
    SetLastError(gle);
    return tc;
}

static AiThreadCache* get_or_alloc_ai_tls() noexcept {
    AiThreadCache* tc = get_ai_tls_fast();
    if (tc) {
        return tc;
    }
    if (g_ai.tls_idx == TLS_OUT_OF_INDEXES || !g_ai.threads) {
        return nullptr;
    }
    const DWORD gle = GetLastError();
    const LONG idx = InterlockedIncrement(&g_ai.thread_count) - 1;
    if (idx < 0 || static_cast<uint32_t>(idx) >= kMaxAiThreads) {
        InterlockedDecrement(&g_ai.thread_count);
        SetLastError(gle);
        return nullptr;
    }
    tc = &g_ai.threads[idx];
    TlsSetValue(g_ai.tls_idx, tc);
    SetLastError(gle);
    return tc;
}

static inline const uint8_t* lookup_pool_entity(
    const uint8_t* pool,
    uint32_t       handle,
    size_t         entity_handle_offset,
    const uint8_t* null_sentinel) noexcept
{
    if (!pool) {
        return nullptr;
    }
    const uint32_t idx = handle & 0x00FFFFFFu;
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + ai_rva::kPoolCapacityOffset);
    if (idx >= cap) {
        return nullptr;
    }
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + ai_rva::kPoolSlotsOffset);
    if (!slots) {
        return nullptr;
    }
    const uint8_t* ent = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
    if (!ent || ent == null_sentinel) {
        return nullptr;
    }
    if (*reinterpret_cast<const uint32_t*>(ent + entity_handle_offset) != handle) {
        return nullptr;
    }
    return ent;
}

static inline bool is_valid_gal_obj_ptr(
    const uint8_t* gal_pool,
    const uint8_t* null_gal,
    const uint8_t* sys_ptr,
    int32_t        num_nodes,
    int32_t*       out_idx) noexcept
{
    if (!gal_pool || !sys_ptr || sys_ptr == null_gal) {
        return false;
    }
    const uint32_t handle = *reinterpret_cast<const uint32_t*>(sys_ptr + ai_rva::kGalObjHandleOffset);
    const uint32_t idx    = handle & 0x00FFFFFFu;
    if (idx >= static_cast<uint32_t>(num_nodes)) {
        return false;
    }
    const uint8_t* resolved = lookup_pool_entity(gal_pool, handle, ai_rva::kGalObjHandleOffset, null_gal);
    if (resolved != sys_ptr) {
        return false;
    }
    *out_idx = static_cast<int32_t>(idx);
    return true;
}

static bool extract_stellaris_hyperlane_input(
    uintptr_t              exe_base,
    int64_t*               out_base_cost,
    int64_t*               out_base_speed,
    AiHyperlaneGraphInput* out_input)
{
    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullBypassPtr);
    if (!gal_pool) {
        return false;
    }

    const uint32_t cap    = *reinterpret_cast<const uint32_t*>(gal_pool + ai_rva::kPoolCapacityOffset);
    const int32_t  max_id = *reinterpret_cast<const int32_t*>(gal_pool + ai_rva::kPoolMaxIdOffset);
    const int32_t  n      = max_id + 1;
    if (n <= 0 || n > kAiMaxApspNodes || static_cast<uint32_t>(n) > cap) {
        return false;
    }
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(gal_pool + ai_rva::kPoolSlotsOffset);
    if (!slots) {
        return false;
    }

    const int64_t base_cost  = *reinterpret_cast<const int64_t*>(exe_base + ai_rva::kHyperlaneBaseCostPtr);
    const int64_t base_speed = *reinterpret_cast<const int64_t*>(exe_base + ai_rva::kHyperlaneBaseSpeedPtr);
    *out_base_cost  = base_cost;
    *out_base_speed = base_speed;

    out_input->num_nodes = n;
    out_input->row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out_input->edges.clear();
    out_input->edges.reserve(static_cast<size_t>(n) * 4u);
    out_input->global_portal_sys.clear();
    out_input->is_symmetric = true;

    std::vector<uint8_t>   has_portal(static_cast<size_t>(n), 0u);
    std::vector<AiCsrEdge> tmp_edges;
    tmp_edges.reserve(16u);

    for (int32_t u = 0; u < n; ++u) {
        out_input->row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out_input->edges.size());
        const uint8_t* sys = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(u) * 16u + 8u);
        if (!sys || sys == null_gal) {
            continue;
        }
        const uint32_t sys_handle = *reinterpret_cast<const uint32_t*>(sys + ai_rva::kGalObjHandleOffset);
        if ((sys_handle & 0x00FFFFFFu) != static_cast<uint32_t>(u)) {
            continue;
        }

        // Collect hyperlanes
        const int32_t hcnt = *reinterpret_cast<const int32_t*>(sys + ai_rva::kGalObjHyperCntOffset);
        if (hcnt > 0) {
            const uint8_t* hdata = *reinterpret_cast<const uint8_t* const*>(sys + ai_rva::kGalObjHyperDataOffset);
            if (!hdata) {
                return false;
            }
            tmp_edges.clear();
            for (int32_t i = 0; i < hcnt; ++i) {
                const uint8_t* eptr = hdata + static_cast<size_t>(i) * ai_rva::kHyperlaneStride;
                const uint32_t th   = *reinterpret_cast<const uint32_t*>(eptr + ai_rva::kHyperlaneTargetOffset);
                const uint32_t tidx = th & 0x00FFFFFFu;
                if (tidx >= static_cast<uint32_t>(n) || tidx == static_cast<uint32_t>(u)) {
                    continue;
                }
                const uint8_t* tsys = lookup_pool_entity(gal_pool, th, ai_rva::kGalObjHandleOffset, null_gal);
                if (!tsys) {
                    continue;
                }
                const int64_t raw_w = *reinterpret_cast<const int64_t*>(eptr + ai_rva::kHyperlaneWeightOffset);
                const int64_t cost  = ai_calc_hyperlane_travel_cost(raw_w, base_cost, base_speed);
                if (cost <= 0LL) {
                    return false;
                }
                tmp_edges.push_back({ cost, tidx, 0u });
            }
            if (!tmp_edges.empty()) {
                std::sort(tmp_edges.begin(), tmp_edges.end(), [](const AiCsrEdge& a, const AiCsrEdge& b) {
                    if (a.to != b.to) return a.to < b.to;
                    return a.cost < b.cost;
                });
                size_t wpos = 0u;
                for (size_t r = 0u; r < tmp_edges.size(); ++r) {
                    if (wpos == 0u || tmp_edges[r].to != tmp_edges[wpos - 1u].to) {
                        tmp_edges[wpos++] = tmp_edges[r];
                    }
                }
                out_input->edges.insert(
                    out_input->edges.end(),
                    tmp_edges.begin(),
                    tmp_edges.begin() + static_cast<ptrdiff_t>(wpos));
            }
        }

        // Collect portal systems (any system with >= 1 bypass or connected bypass destination — no 512 cap!)
        const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + ai_rva::kGalObjBpCntOffset);
        if (bcnt > 0) {
            has_portal[static_cast<size_t>(u)] = 1u;
            const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + ai_rva::kGalObjBpDataOffset);
            if (bdata && bp_pool) {
                for (int32_t bi = 0; bi < bcnt; ++bi) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, bdata[bi], ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(bp + ai_rva::kBypassConnCntOffset);
                    const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + ai_rva::kBypassConnDataOffset);
                    if (ccnt > 0 && cdata) {
                        for (int32_t ci = 0; ci < ccnt; ++ci) {
                            const uint8_t* dbp = lookup_pool_entity(bp_pool, cdata[ci], ai_rva::kBypassHandleOffset, null_bp);
                            if (!dbp) continue;
                            const uint32_t dsh = *reinterpret_cast<const uint32_t*>(dbp + ai_rva::kBypassSystemOffset);
                            const uint32_t dsi = dsh & 0x00FFFFFFu;
                            if (dsi < static_cast<uint32_t>(n)) {
                                has_portal[dsi] = 1u;
                            }
                        }
                    }
                }
            }
        }
    }
    out_input->row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out_input->edges.size());

    for (int32_t u = 0; u < n; ++u) {
        if (has_portal[static_cast<size_t>(u)]) {
            out_input->global_portal_sys.push_back(u);
        }
    }
    return true;
}

static GalaxyHyperlaneGraph* get_or_build_active_graph() {
    const uint64_t cur_epoch   = g_ai.topology_epoch.load(std::memory_order_acquire);
    const auto*    dm_base     = reinterpret_cast<const uint8_t*>(g_ai.exe_base + ai_rva::kGlobalDistMatrix);
    const void*    cur_dm_data = *reinterpret_cast<const void* const*>(dm_base + 0x08u);
    const int32_t  cur_dm_size = *reinterpret_cast<const int32_t*>(dm_base + 0x14u);
    const int64_t  cur_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseCostPtr);
    const int64_t  cur_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseSpeedPtr);

    GalaxyHyperlaneGraph* g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->epoch == cur_epoch &&
        g->dist_mat_data == cur_dm_data &&
        g->dist_mat_size == cur_dm_size &&
        g->base_cost_global == cur_bcost &&
        g->base_speed_global == cur_bspeed) {
        return g;
    }

    AcquireSRWLockExclusive(&g_ai.graph_build_lock);
    const uint64_t locked_epoch   = g_ai.topology_epoch.load(std::memory_order_acquire);
    const void*    locked_dm_data = *reinterpret_cast<const void* const*>(dm_base + 0x08u);
    const int32_t  locked_dm_size = *reinterpret_cast<const int32_t*>(dm_base + 0x14u);
    const int64_t  locked_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseCostPtr);
    const int64_t  locked_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseSpeedPtr);

    g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->epoch == locked_epoch &&
        g->dist_mat_data == locked_dm_data &&
        g->dist_mat_size == locked_dm_size &&
        g->base_cost_global == locked_bcost &&
        g->base_speed_global == locked_bspeed) {
        ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
        return g;
    }

    const int64_t t0 = read_qpc_i64();
    AiHyperlaneGraphInput input{};
    int64_t extracted_cost  = 0;
    int64_t extracted_speed = 0;
    if (!extract_stellaris_hyperlane_input(g_ai.exe_base, &extracted_cost, &extracted_speed, &input)) {
        ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
        return nullptr;
    }

    auto* fresh = new GalaxyHyperlaneGraph();
    fresh->epoch             = locked_epoch;
    fresh->dist_mat_data     = locked_dm_data;
    fresh->dist_mat_size     = locked_dm_size;
    fresh->base_cost_global  = extracted_cost;
    fresh->base_speed_global = extracted_speed;

    if (!build_galaxy_hyperlane_graph(input, 1u, fresh)) {
        delete fresh;
        ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
        return nullptr;
    }

    const int64_t t1 = read_qpc_i64();
    GalaxyHyperlaneGraph* prev = g_ai.active_graph.exchange(fresh, std::memory_order_acq_rel);
    if (prev) {
        AcquireSRWLockExclusive(&g_ai.retire_lock);
        g_ai.retired_graphs.push_back(prev);
        ReleaseSRWLockExclusive(&g_ai.retire_lock);
    }

    g_ai.graph_builds.fetch_add(1u, std::memory_order_relaxed);
    g_ai.graph_build_qpc_total.fetch_add(t1 - t0, std::memory_order_relaxed);
    g_ai.last_num_nodes.store(static_cast<uint32_t>(fresh->num_nodes), std::memory_order_relaxed);
    g_ai.last_num_global_portals.store(fresh->num_global_portals, std::memory_order_relaxed);

    if (g_ai.log_fn) {
        g_ai.log_fn("OPT_AI: built sparse GalaxyHyperlaneGraph epoch=%llu N=%d E=%zu G=%u (%.1f KB) in %.3f ms",
                    static_cast<unsigned long long>(locked_epoch),
                    fresh->num_nodes,
                    fresh->edge_to.size(),
                    fresh->num_global_portals,
                    static_cast<double>(fresh->memory_bytes()) / 1024.0,
                    qpc_elapsed_ms(t0, t1, g_ai.qpc_freq));
    }

    ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
    return fresh;
}

static inline bool sys_contains_bypass(const uint8_t* sys, uint32_t bp_handle) noexcept {
    const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + ai_rva::kGalObjBpCntOffset);
    if (bcnt <= 0) {
        return false;
    }
    const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + ai_rva::kGalObjBpDataOffset);
    if (!bdata) {
        return false;
    }
    for (int32_t i = 0; i < bcnt; ++i) {
        if (bdata[i] == bp_handle) {
            return true;
        }
    }
    return false;
}

static inline bool sorted_array_contains(const uint32_t* data, int32_t count, uint32_t val) noexcept {
    if (!data || count <= 0) {
        return false;
    }
    return std::binary_search(data, data + count, val);
}

// Compute fast structural hash of a country's usable bypass graph (plus always-usable bypasses if requested).
static uint64_t compute_country_bypass_hash(
    uintptr_t      exe_base,
    uint64_t       graph_epoch,
    const uint8_t* country,
    bool           allow_always_flag)
{
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + ai_rva::kCountryUsableBpCnt);
    const uint8_t*  bp_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassPoolPtr);
    const uint8_t*  null_bp = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullBypassPtr);

    uint64_t h = 14695981039346656037ULL;
    h = fnv1a_mix_u64(h, graph_epoch);
    h = fnv1a_mix_u64(h, static_cast<uint64_t>(ub_cnt));
    h = fnv1a_mix_u64(h, allow_always_flag ? 1ULL : 0ULL);

    auto hash_bp = [&](uint32_t bph) {
        h = fnv1a_mix_u64(h, bph);
        const uint8_t* bp = lookup_pool_entity(bp_pool, bph, ai_rva::kBypassHandleOffset, null_bp);
        if (!bp) return;
        const uint32_t sh   = *reinterpret_cast<const uint32_t*>(bp + ai_rva::kBypassSystemOffset);
        const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
        const int32_t  ccnt = *reinterpret_cast<const int32_t*>(bp + ai_rva::kBypassConnCntOffset);
        h = fnv1a_mix_u64(h, sh);
        h = fnv1a_mix_u64(h, static_cast<uint64_t>(ccnt));
        if (type) {
            const uint64_t tinfo =
                static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + ai_rva::kBpTypeWindupOffset)) |
                (static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + ai_rva::kBpTypeWinddownOffset)) << 32u);
            h = fnv1a_mix_u64(h, tinfo);
            if (allow_always_flag) {
                h = fnv1a_mix_u64(h, *reinterpret_cast<const uint8_t*>(type + ai_rva::kBpTypeAlwaysFlagOff));
            }
        }
        if (ccnt > 0) {
            const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + ai_rva::kBypassConnDataOffset);
            if (cdata) {
                uint64_t cxor = 0u;
                uint64_t csum = 0u;
                for (int32_t ci = 0; ci < ccnt; ++ci) {
                    cxor ^= cdata[ci];
                    csum += cdata[ci];
                }
                h = fnv1a_mix_u64(h, cxor ^ (csum << 17u));
            }
        }
    };

    if (ub_data && ub_cnt > 0) {
        for (int32_t i = 0; i < ub_cnt; ++i) {
            hash_bp(ub_data[i]);
        }
    }

    if (allow_always_flag) {
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGameStatePtr);
        if (gs) {
            const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + ai_rva::kGameStateAllBpDataOff);
            const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + ai_rva::kGameStateAllBpCntOff);
            h = fnv1a_mix_u64(h, static_cast<uint64_t>(all_cnt));
            if (all_bp && all_cnt > 0) {
                for (int32_t i = 0; i < all_cnt; ++i) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, all_bp[i], ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
                    if (type && *reinterpret_cast<const uint8_t*>(type + ai_rva::kBpTypeAlwaysFlagOff) != 0u) {
                        hash_bp(all_bp[i]);
                    }
                }
            }
        }
    }

    return h;
}

static void read_country_sorted_usable_bypasses(
    const uint8_t*         country,
    std::vector<uint32_t>* out_sorted_ub)
{
    out_sorted_ub->clear();
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + ai_rva::kCountryUsableBpCnt);
    if (!ub_data || ub_cnt <= 0) {
        return;
    }
    out_sorted_ub->assign(ub_data, ub_data + ub_cnt);
    if (!std::is_sorted(out_sorted_ub->begin(), out_sorted_ub->end())) {
        std::sort(out_sorted_ub->begin(), out_sorted_ub->end());
    }
}

static bool extract_country_bypass_edges(
    uintptr_t                          exe_base,
    const GalaxyHyperlaneGraph&        graph,
    const std::vector<uint32_t>&       sorted_ub_vec,
    bool                               allow_always_flag,
    std::vector<AiDirectedBypassEdge>* out_edges)
{
    out_edges->clear();

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullBypassPtr);
    if (!gal_pool || !bp_pool) {
        return false;
    }

    const int32_t   ub_cnt    = static_cast<int32_t>(sorted_ub_vec.size());
    const uint32_t* sorted_ub = (ub_cnt > 0) ? sorted_ub_vec.data() : nullptr;
    if (ub_cnt <= 0 && !allow_always_flag) {
        return true;
    }

    const int32_t n = graph.num_nodes;
    out_edges->reserve(static_cast<size_t>((std::max)(ub_cnt, 16)) * 4u);

    auto emit_from_src_bp = [&](uint32_t src_bph, bool force_always) {
        const uint8_t* src_bp = lookup_pool_entity(bp_pool, src_bph, ai_rva::kBypassHandleOffset, null_bp);
        if (!src_bp) return;

        const uint32_t src_sys_h = *reinterpret_cast<const uint32_t*>(src_bp + ai_rva::kBypassSystemOffset);
        const uint32_t src_idx   = src_sys_h & 0x00FFFFFFu;
        if (src_idx >= static_cast<uint32_t>(n)) return;
        const uint8_t* src_sys = lookup_pool_entity(gal_pool, src_sys_h, ai_rva::kGalObjHandleOffset, null_gal);
        if (!src_sys || !sys_contains_bypass(src_sys, src_bph)) return;

        const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(src_bp + ai_rva::kBypassConnCntOffset);
        const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(src_bp + ai_rva::kBypassConnDataOffset);
        if (ccnt <= 0 || !cdata) return;

        for (int32_t ci = 0; ci < ccnt; ++ci) {
            const uint32_t dst_bph = cdata[ci];
            if (!force_always && !sorted_array_contains(sorted_ub, ub_cnt, dst_bph)) {
                continue;
            }
            const uint8_t* dst_bp = lookup_pool_entity(bp_pool, dst_bph, ai_rva::kBypassHandleOffset, null_bp);
            if (!dst_bp) continue;

            const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + ai_rva::kBypassSystemOffset);
            const uint32_t dst_idx   = dst_sys_h & 0x00FFFFFFu;
            if (dst_idx >= static_cast<uint32_t>(n) || dst_idx == src_idx) continue;
            const uint8_t* dst_sys = lookup_pool_entity(gal_pool, dst_sys_h, ai_rva::kGalObjHandleOffset, null_gal);
            if (!dst_sys) continue;

            int64_t w_cost = ai_rva::kFixedOne;
            const uint8_t* dst_type = *reinterpret_cast<const uint8_t* const*>(dst_bp + ai_rva::kBypassTypePtrOffset);
            if (dst_type) {
                const int32_t windup   = *reinterpret_cast<const int32_t*>(dst_type + ai_rva::kBpTypeWindupOffset);
                const int32_t winddown = *reinterpret_cast<const int32_t*>(dst_type + ai_rva::kBpTypeWinddownOffset);
                w_cost = ai_calc_bypass_travel_cost(windup, winddown);
            }
            out_edges->push_back({ static_cast<int32_t>(src_idx), static_cast<int32_t>(dst_idx), w_cost });
        }
    };

    if (!allow_always_flag) {
        for (int32_t i = 0; i < ub_cnt; ++i) {
            emit_from_src_bp(sorted_ub[i], false);
        }
    } else {
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGameStatePtr);
        if (!gs) {
            return false;
        }
        const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + ai_rva::kGameStateAllBpDataOff);
        const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + ai_rva::kGameStateAllBpCntOff);
        if (!all_bp || all_cnt <= 0) {
            return true;
        }
        for (int32_t i = 0; i < all_cnt; ++i) {
            const uint32_t bph = all_bp[i];
            const uint8_t* bp  = lookup_pool_entity(bp_pool, bph, ai_rva::kBypassHandleOffset, null_bp);
            if (!bp) continue;
            const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
            const bool is_always = (type != nullptr) &&
                                   (*reinterpret_cast<const uint8_t*>(type + ai_rva::kBpTypeAlwaysFlagOff) != 0u);
            if (is_always) {
                emit_from_src_bp(bph, true);
            } else if (sorted_array_contains(sorted_ub, ub_cnt, bph)) {
                emit_from_src_bp(bph, false);
            }
        }
    }

    return true;
}

static const CountryBypassSnapshot* get_or_build_country_snapshot(
    const GalaxyHyperlaneGraph& graph,
    const uint8_t*              country,
    bool                        allow_always_flag)
{
    const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
    if (cid >= kMaxCountrySlots) {
        return nullptr;
    }

    CountryPortalSlot& slot = g_ai.country_slots[cid];
    auto& atomic_ptr = allow_always_flag ? slot.snap_always_bp : slot.snap_standard;
    auto& slot_tgen  = allow_always_flag ? slot.tick_gen_always : slot.tick_gen_std;

    const bool     in_ai    = (g_ai.in_update_ai.load(std::memory_order_acquire) != 0u);
    const uint64_t cur_tgen = in_ai ? g_ai.ai_tick_gen.load(std::memory_order_acquire) : 0u;

    // 1. Ultra-fast path inside UpdateAI (per-country tick_gen -> 0 locks, 0 hashing, ~1 ns!)
    const CountryBypassSnapshot* cur = atomic_ptr.load(std::memory_order_acquire);
    if (cur && cur->graph_epoch == graph.epoch && in_ai &&
        slot_tgen.load(std::memory_order_relaxed) == cur_tgen) {
        return cur;
    }

    // 2. Validate bypass hash (once per country per UpdateAI tick, or per call outside UpdateAI)
    const uint64_t bhash = compute_country_bypass_hash(g_ai.exe_base, graph.epoch, country, allow_always_flag);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            slot_tgen.store(cur_tgen, std::memory_order_relaxed);
        }
        return cur;
    }

    // 3. Slow path: acquire per-country SRWLock, check cross-country shared snapshot pool, or build CSR
    AcquireSRWLockExclusive(&slot.lock);
    cur = atomic_ptr.load(std::memory_order_acquire);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            slot_tgen.store(cur_tgen, std::memory_order_relaxed);
        }
        ReleaseSRWLockExclusive(&slot.lock);
        return cur;
    }

    std::vector<uint32_t> sorted_ub;
    read_country_sorted_usable_bypasses(country, &sorted_ub);

    std::shared_ptr<const CountryBypassSnapshot> chosen;
    bool dedup_hit = false;

    AcquireSRWLockExclusive(&g_ai.shared_snap_lock);
    if (g_ai.shared_pool_epoch != graph.epoch) {
        if (!g_ai.shared_snap_pool.empty()) {
            AcquireSRWLockExclusive(&g_ai.retire_lock);
            for (auto& old_e : g_ai.shared_snap_pool) {
                if (old_e.snap) {
                    g_ai.retired_country_snaps.push_back(std::move(old_e.snap));
                }
            }
            ReleaseSRWLockExclusive(&g_ai.retire_lock);
            g_ai.shared_snap_pool.clear();
        }
        g_ai.shared_pool_epoch = graph.epoch;
    } else {
        for (const auto& entry : g_ai.shared_snap_pool) {
            if (entry.bypass_hash == bhash &&
                entry.allow_always == allow_always_flag &&
                entry.graph_epoch == graph.epoch &&
                entry.sorted_ub == sorted_ub) {
                chosen    = entry.snap;
                dedup_hit = true;
                break;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_ai.shared_snap_lock);

    if (dedup_hit && chosen) {
        g_ai.country_snap_dedup_hits.fetch_add(1u, std::memory_order_relaxed);
    } else {
        auto fresh_mut = std::make_shared<CountryBypassSnapshot>();
        std::vector<AiDirectedBypassEdge> edges;
        const bool build_weighted = !allow_always_flag;

        if (!extract_country_bypass_edges(g_ai.exe_base, graph, sorted_ub, allow_always_flag, &edges) ||
            !build_country_bypass_snapshot(graph, edges, build_weighted, fresh_mut.get()))
        {
            // Cache immutable negative sentinel so slot.lock is NEVER re-entered on fallback!
            fresh_mut->snap_uid    = g_next_snap_uid.fetch_add(1u, std::memory_order_relaxed);
            fresh_mut->graph_epoch = graph.epoch;
            fresh_mut->bypass_hash = bhash;
            fresh_mut->num_nodes   = graph.num_nodes;
            fresh_mut->unsupported = true;
            fresh_mut->has_time    = false;
            g_ai.country_snap_unsupported.fetch_add(1u, std::memory_order_relaxed);
            chosen = std::move(fresh_mut);
        } else {
            fresh_mut->bypass_hash = bhash;
            g_ai.country_matrix_builds.fetch_add(1u, std::memory_order_relaxed);

            AcquireSRWLockExclusive(&g_ai.shared_snap_lock);
            if (g_ai.shared_pool_epoch == graph.epoch) {
                bool raced_existing = false;
                for (const auto& entry : g_ai.shared_snap_pool) {
                    if (entry.bypass_hash == bhash &&
                        entry.allow_always == allow_always_flag &&
                        entry.graph_epoch == graph.epoch &&
                        entry.sorted_ub == sorted_ub) {
                        chosen         = entry.snap;
                        raced_existing = true;
                        break;
                    }
                }
                if (!raced_existing) {
                    chosen = std::move(fresh_mut);
                    g_ai.shared_snap_pool.push_back({
                        graph.epoch,
                        bhash,
                        allow_always_flag,
                        std::move(sorted_ub),
                        chosen
                    });
                }
            } else {
                chosen = std::move(fresh_mut);
            }
            ReleaseSRWLockExclusive(&g_ai.shared_snap_lock);
        }
    }

    auto& owned_ref = allow_always_flag ? slot.owned_always_bp : slot.owned_standard;
    std::shared_ptr<const CountryBypassSnapshot> prev_owned = std::move(owned_ref);
    owned_ref = chosen;

    const CountryBypassSnapshot* raw_chosen = chosen.get();
    atomic_ptr.store(raw_chosen, std::memory_order_release);
    if (in_ai) {
        slot_tgen.store(cur_tgen, std::memory_order_relaxed);
    }

    if (prev_owned) {
        AcquireSRWLockExclusive(&g_ai.retire_lock);
        g_ai.retired_country_snaps.push_back(std::move(prev_owned));
        ReleaseSRWLockExclusive(&g_ai.retire_lock);
    }

    ReleaseSRWLockExclusive(&slot.lock);
    return raw_chosen;
}

static void gc_retired_snapshots_single_threaded() {
    // Called ONLY on the single main thread at UpdateAI entry (zero workers inside 0x0083c920/cc10/d1f0!)
    AcquireSRWLockExclusive(&g_ai.retire_lock);
    const bool had_any = !g_ai.retired_graphs.empty() || !g_ai.retired_country_snaps.empty();
    if (had_any) {
        g_ai.tls_cache_gen.fetch_add(1u, std::memory_order_acq_rel);
        for (GalaxyHyperlaneGraph* p : g_ai.retired_graphs) {
            delete p;
        }
        g_ai.retired_graphs.clear();
        g_ai.retired_country_snaps.clear();
    }
    ReleaseSRWLockExclusive(&g_ai.retire_lock);
}

enum class BypassQueryMode : uint8_t {
    Weighted = 0, // 0x0083c920
    Hops     = 1, // 0x0083cc10
    AlwaysBp = 2  // 0x0083d1f0
};

static AiDistResult* handle_bypass_dist_query(
    BypassQueryMode mode,
    GetBypassDistFn orig_fn,
    void*           country_v,
    AiDistResult*   out,
    void*           src_v,
    void*           dst_v)
{
    if (!country_v || !out || !src_v || !dst_v) {
        return orig_fn(country_v, out, src_v, dst_v);
    }

    const auto*    country = static_cast<const uint8_t*>(country_v);
    AiThreadCache* tc      = get_or_alloc_ai_tls();

    // Exact vanilla guard (0x0083c94c / 0x0083cc3c / 0x0083d21c):
    // If country->usable_bypasses.size == 0, immediately return {-100000, 0xFFFF}!
    if (*reinterpret_cast<const int32_t*>(country + ai_rva::kCountryUsableBpCnt) == 0) {
        out->dist = ai_rva::kUnreachableDist;
        out->hops = ai_rva::kUnreachableHops;
        if (tc) ++tc->queries_zero_bypasses;
        return out;
    }

    const GalaxyHyperlaneGraph* graph = get_or_build_active_graph();
    if (!graph) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, out, src_v, dst_v);
    }

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + ai_rva::kNullGalacticObjectPtr);

    int32_t src_idx = -1;
    int32_t dst_idx = -1;
    if (!is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(src_v), graph->num_nodes, &src_idx) ||
        !is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(dst_v), graph->num_nodes, &dst_idx)) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, out, src_v, dst_v);
    }

    if (src_idx == dst_idx) {
        out->dist = 0LL;
        out->hops = 0u;
        if (tc) {
            if (mode == BypassQueryMode::Weighted) ++tc->queries_weighted_fast;
            else if (mode == BypassQueryMode::Hops) ++tc->queries_hops_fast;
            else ++tc->queries_alwaysbp_fast;
        }
        return out;
    }

    const bool allow_always = (mode == BypassQueryMode::AlwaysBp);
    const CountryBypassSnapshot* snap = get_or_build_country_snapshot(*graph, country, allow_always);
    if (!snap || snap->unsupported) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, out, src_v, dst_v);
    }

    const uint64_t tgen = g_ai.tls_cache_gen.load(std::memory_order_acquire);
    AiDistResult fast_res{};
    if (mode == BypassQueryMode::Weighted) {
        fast_res = query_portal_weighted(*graph, *snap, src_idx, dst_idx, tc, tgen);
        if (tc) ++tc->queries_weighted_fast;
    } else {
        fast_res = query_portal_hops(*graph, *snap, src_idx, dst_idx, tc, tgen);
        if (tc) {
            if (mode == BypassQueryMode::Hops) ++tc->queries_hops_fast;
            else ++tc->queries_alwaysbp_fast;
        }
    }

    // Optional live shadow verification against vanilla orig_fn (MTS_AI_VERIFY)
    if (g_ai.verify_limit > 0u) {
        const uint64_t slot_n = g_ai.verify_checked.load(std::memory_order_relaxed);
        if (slot_n < g_ai.verify_limit) {
            const uint64_t claimed = g_ai.verify_checked.fetch_add(1u, std::memory_order_relaxed);
            if (claimed < g_ai.verify_limit) {
                AiDistResult van_res{};
                orig_fn(country_v, &van_res, src_v, dst_v);
                if (fast_res.dist != van_res.dist || fast_res.hops != van_res.hops) {
                    g_ai.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                    const uint32_t log_id = g_ai.verify_logged.fetch_add(1u, std::memory_order_relaxed);
                    if (log_id < 16u && g_ai.log_fn) {
                        const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
                        g_ai.log_fn("OPT_AI VERIFY MISMATCH #%u mode=%u cid=%u src=%d dst=%d k=%u fast=(%lld,%u) van=(%lld,%u)",
                                    log_id + 1u,
                                    static_cast<unsigned>(mode),
                                    cid,
                                    src_idx,
                                    dst_idx,
                                    snap->k,
                                    static_cast<long long>(fast_res.dist),
                                    static_cast<unsigned>(fast_res.hops),
                                    static_cast<long long>(van_res.dist),
                                    static_cast<unsigned>(van_res.hops));
                    }
                }
            } else {
                g_ai.verify_checked.fetch_sub(1u, std::memory_order_relaxed);
            }
        }
    }

    out->dist = fast_res.dist;
    out->hops = fast_res.hops;
    return out;
}

static AiDistResult* __fastcall detour_get_bypass_dist_weighted(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::Weighted, g_ai.orig_dist_weighted, country, out, src, dst);
}

static AiDistResult* __fastcall detour_get_bypass_dist_hops(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::Hops, g_ai.orig_dist_hops, country, out, src, dst);
}

static AiDistResult* __fastcall detour_get_bypass_dist_alwaysbp(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::AlwaysBp, g_ai.orig_dist_alwaysbp, country, out, src, dst);
}

static void __fastcall detour_compute_nearest_bypass(void* a1, void* a2, void* a3) {
    g_ai.topology_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_ai.orig_nearest_bypass(a1, a2, a3);
}

static uint64_t compute_ai_country_weight(uintptr_t exe_base, const void* ai_country_v) noexcept {
    if (!ai_country_v) {
        return 0u;
    }
    const auto*    ai_c     = static_cast<const uint8_t*>(ai_country_v);
    const uint32_t c_handle = *reinterpret_cast<const uint32_t*>(ai_c + ai_rva::kAiCountryHandleOffset);
    const uint8_t* c_pool   = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kCountryPoolPtr);
    const uint8_t* null_c   = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullCountryPtr);
    const uint8_t* c        = lookup_pool_entity(c_pool, c_handle, ai_rva::kCountryHandleOffset, null_c);
    if (!c) {
        return 0u;
    }

    int32_t colonies = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryColoniesCntOff);
    int32_t wars     = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryWarsCntOffset);
    int32_t fleets   = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryFleetsCntOff);
    int32_t bypasses = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryUsableBpCnt);

    if (colonies < 0 || colonies > 100000) colonies = 0;
    if (wars < 0 || wars > 10000)          wars     = 0;
    if (fleets < 0 || fleets > 200000)     fleets   = 0;
    if (bypasses < 0 || bypasses > 100000) bypasses = 0;

    uint64_t w = static_cast<uint64_t>(colonies) * 8ULL + static_cast<uint64_t>(fleets) * 4ULL;
    if (wars > 0) {
        w += 128ULL + static_cast<uint64_t>(fleets) * 4ULL;
    }
    if (bypasses > 0) {
        w += 32ULL;
    }
    return w;
}

// Machine-code verified match to 0x00c9a970..0x00c9a988 + 0x00c9ab0a..0x00c9ab47:
// Returns true iff we are on the Main Thread during interactive non-minimized tpt == 1 mid-tick rendering.
static bool is_interactive_midtick_main_thread(uintptr_t exe_base) noexcept {
    if (*reinterpret_cast<const uint8_t*>(exe_base + ai_rva::kRenderDuringPforFlag) == 0u) {
        return false;
    }
    if (*reinterpret_cast<const int32_t*>(exe_base + ai_rva::kTicksPerTurnGlobal) != 1) {
        return false;
    }
    const uint8_t* app = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kAppPtr);
    if (!app || app[ai_rva::kAppMinimizedOffset] != 0u || app[ai_rva::kAppInMidTickOffset] == 0u) {
        return false;
    }
    const uint32_t exe_tls_idx = *reinterpret_cast<const uint32_t*>(exe_base + ai_rva::kExeTlsIndex);
    const auto*    tls_array   = reinterpret_cast<const uintptr_t*>(__readgsqword(0x58));
    if (!tls_array) {
        return false;
    }
    const uintptr_t tls_block = tls_array[exe_tls_idx];
    if (!tls_block) {
        return false;
    }
    const uint32_t init_flag = *reinterpret_cast<const uint32_t*>(tls_block + ai_rva::kTlsMainThreadInitFlag);
    if ((init_flag & 1u) == 0u) {
        return false;
    }
    return *reinterpret_cast<const uint8_t*>(tls_block + ai_rva::kTlsIsMainThreadByte) != 0u;
}

static void __fastcall detour_ai_parallel_tptn(void** arr_ptr, int32_t begin, int32_t end, int32_t mode) {
    const uint32_t prev_depth = g_ai.in_update_ai.fetch_add(1u, std::memory_order_acq_rel);
    if (prev_depth == 0u) {
        gc_retired_snapshots_single_threaded();
        g_ai.ai_tick_gen.fetch_add(1u, std::memory_order_acq_rel);
    }

    if (g_ai.lpt_on && arr_ptr && *arr_ptr && begin == 0 && end >= 2 && end <= 4096) {
        auto* orig_arr = static_cast<void**>(*arr_ptr);
        std::vector<uint64_t> weights(static_cast<size_t>(end));
        std::vector<int32_t>  order(static_cast<size_t>(end));
        std::vector<void*>    sorted_arr(static_cast<size_t>(end));

        for (int32_t i = 0; i < end; ++i) {
            weights[static_cast<size_t>(i)] = compute_ai_country_weight(g_ai.exe_base, orig_arr[i]);
        }
        compute_lpt_order(weights.data(), end, order.data());
        for (int32_t i = 0; i < end; ++i) {
            sorted_arr[static_cast<size_t>(i)] = orig_arr[order[static_cast<size_t>(i)]];
        }

        g_ai.lpt_dispatches.fetch_add(1u, std::memory_order_relaxed);
        g_ai.lpt_countries_sorted.fetch_add(static_cast<uint64_t>(end), std::memory_order_relaxed);

        void* sorted_data = sorted_arr.data();
        g_ai.orig_ai_tptn(&sorted_data, 0, end, mode);
    } else {
        g_ai.orig_ai_tptn(arr_ptr, begin, end, mode);
    }

    g_ai.in_update_ai.fetch_sub(1u, std::memory_order_acq_rel);
}

// ============================================================================
// Disassembly-Verified Main-Thread Freeze Prevention in 0x00c9a6e0 (`tpt == 1`):
//   1. `CAICountry::UpdateParallel` (`0x00c9a53f..0x00c9a555`) sets
//      `pfor_ctx->max_tasks = normal_workers + 1` (e.g. 12 tasks for 11 workers).
//      In `0x00c9b440`, tasks `0..W-1` go to the worker ring, leaving task `W`
//      (`M - 1`) unclaimed (`[task + 0x4c] == 0`) so the Main Thread at `0x00c9aaae`
//      is FORCED to steal task `M - 1` and enter `0x00c9c110` (`0x00c9c167`).
//   2. Inside `0x00c9c110`, `0x00c9c25e` calls `0x002db4b0` (`TryMidTickRender`)
//      ONLY between countries — never inside `country->vtable[+0x40]()` (`0x00c9c20c`).
//      Because the Main Thread is already awake on CPU, it hits `0x00c9c159: lock xadd`
//      in < 1 us (before sleeping workers wake from `SleepConditionVariableCS`),
//      claiming `sorted_arr[0]` (the #1 heaviest war mega-empire under pure LPT!)
//      and freezing D3D11 frames for the entire duration of that single empire!
//   3. When interactive mid-tick rendering is active on the Main Thread and `W >= 2`:
//      - Clamp `local_ctx.max_tasks = min(W, end)` (`>= 2`) so no orphan `(W+1)`-th
//        task forces the Main Thread out of the `0x00c9a9b0..0x00c9ab66` render loop.
//      - Place `lead_light = min(2, end - W)` lightest countries at `sorted_arr[0..1]`
//        ahead of the descending LPT mega-empires `sorted_arr[2..end-1]`, so even if
//        the Main Thread steals a functor before a sleeping worker wakes (~15 us), it
//        executes a < 0.1 ms minor country and pumps `0x002db4b0` (`MidTickRender`)
//        while workers claim all `W` heavy war mega-empires!
// ============================================================================
static void __fastcall detour_ai_parallel_tpt1(void* pfor_ctx_v, void** arr_ptr) {
    const uint32_t prev_depth = g_ai.in_update_ai.fetch_add(1u, std::memory_order_acq_rel);
    if (prev_depth == 0u) {
        gc_retired_snapshots_single_threaded();
        g_ai.ai_tick_gen.fetch_add(1u, std::memory_order_acq_rel);
    }

    if (!pfor_ctx_v || !arr_ptr || !*arr_ptr) {
        g_ai.orig_ai_tpt1(pfor_ctx_v, arr_ptr);
        g_ai.in_update_ai.fetch_sub(1u, std::memory_order_acq_rel);
        return;
    }

    AiParallelForCtx32 local_ctx = *static_cast<const AiParallelForCtx32*>(pfor_ctx_v);
    const int32_t begin = local_ctx.begin;
    const int32_t end   = local_ctx.end;

    int32_t normal_workers = 0;
    if (local_ctx.task_pool) {
        normal_workers = *reinterpret_cast<const int32_t*>(
            static_cast<const uint8_t*>(local_ctx.task_pool) + ai_rva::kTaskPoolNormalCntOff);
    }

    const bool shield_main_render =
        (prev_depth == 0u) &&
        (normal_workers >= 2) &&
        (begin == 0 && end >= 2 && end <= 4096) &&
        is_interactive_midtick_main_thread(g_ai.exe_base);

    void* ctx_to_pass = pfor_ctx_v;
    if (shield_main_render) {
        const int32_t target_tasks = (std::max)(2, (std::min)(normal_workers, end));
        if (target_tasks < local_ctx.max_tasks) {
            local_ctx.max_tasks = target_tasks;
            ctx_to_pass         = &local_ctx;
            g_ai.tpt1_worker_only_dispatches.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    if (g_ai.lpt_on && begin == 0 && end >= 2 && end <= 4096) {
        auto* orig_arr = static_cast<void**>(*arr_ptr);
        std::vector<uint64_t> weights(static_cast<size_t>(end));
        std::vector<int32_t>  order(static_cast<size_t>(end));
        std::vector<void*>    sorted_arr(static_cast<size_t>(end));

        for (int32_t i = 0; i < end; ++i) {
            weights[static_cast<size_t>(i)] = compute_ai_country_weight(g_ai.exe_base, orig_arr[i]);
        }

        const int32_t lead_light = (shield_main_render && end > normal_workers)
            ? (std::min)(2, end - normal_workers)
            : 0;
        compute_tpt1_interactive_order(weights.data(), end, lead_light, order.data());

        for (int32_t i = 0; i < end; ++i) {
            sorted_arr[static_cast<size_t>(i)] = orig_arr[order[static_cast<size_t>(i)]];
        }

        g_ai.lpt_dispatches.fetch_add(1u, std::memory_order_relaxed);
        g_ai.lpt_countries_sorted.fetch_add(static_cast<uint64_t>(end), std::memory_order_relaxed);

        void* sorted_data = sorted_arr.data();
        g_ai.orig_ai_tpt1(ctx_to_pass, &sorted_data);
    } else {
        g_ai.orig_ai_tpt1(ctx_to_pass, arr_ptr);
    }

    g_ai.in_update_ai.fetch_sub(1u, std::memory_order_acq_rel);
}

static void __fastcall detour_diplo_parallel_chunk(void* ctx, void* range) {
    AiThreadCache* tc = get_or_alloc_ai_tls();
    if (tc) {
        ++tc->diplo_chunks_total;
    }

    void* global_cache = *reinterpret_cast<void* const volatile*>(g_ai.exe_base + ai_rva::kGlobalAiOpinionCache);
    if (!global_cache) {
        g_ai.orig_diplo_chunk(ctx, range);
        return;
    }

    const uint32_t exe_tls_idx = *reinterpret_cast<const uint32_t*>(g_ai.exe_base + ai_rva::kExeTlsIndex);
    const auto*    tls_array   = reinterpret_cast<const uintptr_t*>(__readgsqword(0x58));
    if (!tls_array) {
        g_ai.orig_diplo_chunk(ctx, range);
        return;
    }
    const uintptr_t tls_block = tls_array[exe_tls_idx];
    if (!tls_block) {
        g_ai.orig_diplo_chunk(ctx, range);
        return;
    }

    auto* init_flags = reinterpret_cast<uint32_t*>(tls_block + ai_rva::kTlsOpinionInitFlag);
    auto* use_global = reinterpret_cast<uint8_t*>(tls_block + ai_rva::kTlsOpinionUseGlobal);

    if ((*init_flags & 1u) == 0u) {
        *use_global = 0u;
        *init_flags |= 1u;
    }

    const uint8_t prev = *use_global;
    if (prev == 0u) {
        *use_global = 1u;
        if (tc) {
            ++tc->diplo_tls_propagated;
        }
        g_ai.orig_diplo_chunk(ctx, range);
        *use_global = prev;
    } else {
        g_ai.orig_diplo_chunk(ctx, range);
    }
}

} // namespace

// ============================================================================
// Module Lifecycle & Telemetry
// ============================================================================

AiStatsSnapshot get_opt_ai_stats() {
    AiStatsSnapshot s{};
    s.enabled                     = g_ai.enabled;
    s.installed                   = g_ai.installed;
    s.bypass_dist_on              = g_ai.bypass_dist_on;
    s.lpt_on                      = g_ai.lpt_on;
    s.opinion_tls_on              = g_ai.opinion_tls_on;
    s.hooks_ok                    = g_ai.hooks_ok;
    s.hooks_failed                = g_ai.hooks_failed;

    s.graph_builds                = g_ai.graph_builds.load(std::memory_order_relaxed);
    s.graph_build_total_ms        = qpc_elapsed_ms(0, g_ai.graph_build_qpc_total.load(std::memory_order_relaxed), g_ai.qpc_freq);
    s.last_num_nodes              = g_ai.last_num_nodes.load(std::memory_order_relaxed);
    s.last_num_global_portals     = g_ai.last_num_global_portals.load(std::memory_order_relaxed);
    s.country_matrix_builds       = g_ai.country_matrix_builds.load(std::memory_order_relaxed);
    s.country_snap_dedup_hits     = g_ai.country_snap_dedup_hits.load(std::memory_order_relaxed);
    s.country_snap_unsupported    = g_ai.country_snap_unsupported.load(std::memory_order_relaxed);

    s.lpt_dispatches              = g_ai.lpt_dispatches.load(std::memory_order_relaxed);
    s.lpt_countries_sorted        = g_ai.lpt_countries_sorted.load(std::memory_order_relaxed);
    s.tpt1_worker_only_dispatches = g_ai.tpt1_worker_only_dispatches.load(std::memory_order_relaxed);

    s.verify_limit                = g_ai.verify_limit;
    s.verify_checked              = g_ai.verify_checked.load(std::memory_order_relaxed);
    s.verify_mismatches           = g_ai.verify_mismatches.load(std::memory_order_relaxed);

    if (g_ai.threads) {
        const uint32_t nt = (std::min<uint32_t>)(
            static_cast<uint32_t>(InterlockedCompareExchange(const_cast<volatile LONG*>(&g_ai.thread_count), 0, 0)),
            kMaxAiThreads);
        for (uint32_t i = 0u; i < nt; ++i) {
            const AiThreadCache& tc = g_ai.threads[i];
            s.queries_weighted_fast      += tc.queries_weighted_fast;
            s.queries_hops_fast          += tc.queries_hops_fast;
            s.queries_alwaysbp_fast      += tc.queries_alwaysbp_fast;
            s.queries_zero_bypasses      += tc.queries_zero_bypasses;
            s.queries_fallback           += tc.queries_fallback;
            s.dst_cache_hits             += tc.dst_cache_hits;
            s.dst_cache_misses           += tc.dst_cache_misses;
            s.queries_bidir_cold         += tc.queries_bidir_cold;
            s.queries_resumable_promoted += tc.queries_resumable_promoted;
            s.diplo_chunks_total         += tc.diplo_chunks_total;
            s.diplo_tls_propagated       += tc.diplo_tls_propagated;
        }
    }
    return s;
}

OptModuleResult init_opt_ai(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "opt_ai";

    const bool master     = mts_env_bool(L"MTS_OPT_AI", false);
    const bool bypass_on  = mts_env_bool(L"MTS_OPT_AI_BYPASSDIST", master);
    const bool lpt_on     = mts_env_bool(L"MTS_OPT_AI_LPT", master);
    const bool opinion_on = mts_env_bool(L"MTS_OPT_AI_OPINIONTLS", master);

    if (!master && !bypass_on && !lpt_on && !opinion_on) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_AI=0)");
        return res;
    }

    res.enabled          = true;
    g_ai.enabled         = true;
    g_ai.bypass_dist_on  = bypass_on;
    g_ai.lpt_on          = lpt_on;
    g_ai.opinion_tls_on  = opinion_on;
    g_ai.exe_base        = ctx.exe_base;
    g_ai.physical_cores  = ctx.physical_cores;
    g_ai.log_fn          = ctx.log_fn;
    g_ai.hooks_ok        = 0u;
    g_ai.hooks_failed    = 0u;

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_ai.qpc_freq = (freq.QuadPart > 0) ? freq.QuadPart : 1;

    wchar_t vbuf[64] = {};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_AI_VERIFY", vbuf, _countof(vbuf));
    g_ai.verify_limit = (vlen > 0 && vlen < _countof(vbuf)) ? parse_ai_verify_limit(vbuf) : 0u;

    // Allocate lightweight per-thread TLS cache headers (AiQueryScratch is lazily allocated per active thread)
    g_ai.threads = static_cast<AiThreadCache*>(
        VirtualAlloc(nullptr, sizeof(AiThreadCache) * kMaxAiThreads, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (g_ai.threads) {
        g_ai.tls_idx = TlsAlloc();
        if (g_ai.tls_idx != TLS_OUT_OF_INDEXES) {
            g_ai.fast_teb_tls = probe_fast_teb_tls(g_ai.tls_idx);
        }
    }

    auto install = [&](const char* name, uint32_t rva, void* detour, void** orig, const uint8_t* sig, size_t sig_len) {
        if (mts_install_detour(name, ctx.exe_base + rva, detour, orig, sig, sig_len)) {
            ++g_ai.hooks_ok;
        } else {
            ++g_ai.hooks_failed;
        }
    };

    if (bypass_on) {
        install("GetBypassDistWeighted", ai_rva::kGetBypassDistWeighted,
                reinterpret_cast<void*>(&detour_get_bypass_dist_weighted),
                reinterpret_cast<void**>(&g_ai.orig_dist_weighted),
                kSigGetBypassDistWeighted, sizeof(kSigGetBypassDistWeighted));
        install("GetBypassDistHops", ai_rva::kGetBypassDistHops,
                reinterpret_cast<void*>(&detour_get_bypass_dist_hops),
                reinterpret_cast<void**>(&g_ai.orig_dist_hops),
                kSigGetBypassDistHops, sizeof(kSigGetBypassDistHops));
        install("GetBypassDistAlwaysBp", ai_rva::kGetBypassDistAlwaysBp,
                reinterpret_cast<void*>(&detour_get_bypass_dist_alwaysbp),
                reinterpret_cast<void**>(&g_ai.orig_dist_alwaysbp),
                kSigGetBypassDistAlwaysBp, sizeof(kSigGetBypassDistAlwaysBp));
        install("ComputeNearestBypass", ai_rva::kComputeNearestBypass,
                reinterpret_cast<void*>(&detour_compute_nearest_bypass),
                reinterpret_cast<void**>(&g_ai.orig_nearest_bypass),
                kSigComputeNearestBypass, sizeof(kSigComputeNearestBypass));
    }

    // Install dispatch hooks whenever bypass_on (for ai_tick_gen + single-threaded GC) OR lpt_on!
    if (bypass_on || lpt_on) {
        install("AiParallelDispatchTptN", ai_rva::kAiParallelDispatchTptN,
                reinterpret_cast<void*>(&detour_ai_parallel_tptn),
                reinterpret_cast<void**>(&g_ai.orig_ai_tptn),
                kSigAiParallelDispatchTptN, sizeof(kSigAiParallelDispatchTptN));
        install("AiParallelDispatchTpt1", ai_rva::kAiParallelDispatchTpt1,
                reinterpret_cast<void*>(&detour_ai_parallel_tpt1),
                reinterpret_cast<void**>(&g_ai.orig_ai_tpt1),
                kSigAiParallelDispatchTpt1, sizeof(kSigAiParallelDispatchTpt1));
    }

    if (opinion_on) {
        install("DiploParallelChunk", ai_rva::kDiploParallelChunk,
                reinterpret_cast<void*>(&detour_diplo_parallel_chunk),
                reinterpret_cast<void**>(&g_ai.orig_diplo_chunk),
                kSigDiploParallelChunk, sizeof(kSigDiploParallelChunk));
    }

    g_ai.installed   = (g_ai.hooks_ok > 0u && g_ai.hooks_failed == 0u);
    res.installed    = g_ai.installed;
    res.hooks_ok     = g_ai.hooks_ok;
    res.hooks_failed = g_ai.hooks_failed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "bypassdist=%d(bidir_csr) lpt=%d opiniontls=%d verify=%llu fast_tls=%d",
        bypass_on ? 1 : 0,
        lpt_on ? 1 : 0,
        opinion_on ? 1 : 0,
        static_cast<unsigned long long>(g_ai.verify_limit),
        g_ai.fast_teb_tls ? 1 : 0);

    return res;
}

void shutdown_opt_ai(bool process_terminating) {
    if (!g_ai.enabled) {
        return;
    }
    if (!process_terminating) {
        GalaxyHyperlaneGraph* g = g_ai.active_graph.exchange(nullptr, std::memory_order_acq_rel);
        delete g;

        for (uint32_t i = 0u; i < kMaxCountrySlots; ++i) {
            g_ai.country_slots[i].snap_standard.store(nullptr, std::memory_order_release);
            g_ai.country_slots[i].snap_always_bp.store(nullptr, std::memory_order_release);
            g_ai.country_slots[i].owned_standard.reset();
            g_ai.country_slots[i].owned_always_bp.reset();
        }

        AcquireSRWLockExclusive(&g_ai.shared_snap_lock);
        g_ai.shared_snap_pool.clear();
        g_ai.shared_pool_epoch = 0u;
        ReleaseSRWLockExclusive(&g_ai.shared_snap_lock);

        gc_retired_snapshots_single_threaded();

        if (g_ai.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_ai.tls_idx);
            g_ai.tls_idx = TLS_OUT_OF_INDEXES;
        }
        if (g_ai.threads) {
            const uint32_t nt = (std::min<uint32_t>)(
                static_cast<uint32_t>(InterlockedExchange(&g_ai.thread_count, 0)),
                kMaxAiThreads);
            for (uint32_t i = 0u; i < nt; ++i) {
                release_ai_thread_cache_scratch(&g_ai.threads[i]);
            }
            VirtualFree(g_ai.threads, 0, MEM_RELEASE);
            g_ai.threads = nullptr;
        }
    }
    g_ai.installed = false;
}

void append_opt_ai_json(char* buf, size_t buf_cap, size_t* pos) {
    const AiStatsSnapshot s = get_opt_ai_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"installed\": %s, \"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"bypass_dist\": %s, \"lpt\": %s, \"opinion_tls\": %s, "
        "\"graph_builds\": %llu, \"graph_build_ms\": %.2f, \"last_nodes\": %u, \"last_global_portals\": %u, "
        "\"country_matrix_builds\": %llu, \"country_snap_dedup_hits\": %llu, \"country_snap_unsupported\": %llu, "
        "\"queries_weighted_fast\": %llu, \"queries_hops_fast\": %llu, \"queries_alwaysbp_fast\": %llu, "
        "\"queries_zero_bypasses\": %llu, \"queries_fallback\": %llu, "
        "\"dst_cache_hits\": %llu, \"dst_cache_misses\": %llu, "
        "\"queries_bidir_cold\": %llu, \"queries_resumable_promoted\": %llu, "
        "\"lpt_dispatches\": %llu, \"lpt_countries_sorted\": %llu, \"tpt1_worker_only_dispatches\": %llu, "
        "\"diplo_chunks_total\": %llu, \"diplo_tls_propagated\": %llu, "
        "\"verify_limit\": %llu, \"verify_checked\": %llu, \"verify_mismatches\": %llu}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.bypass_dist_on ? "true" : "false",
        s.lpt_on ? "true" : "false",
        s.opinion_tls_on ? "true" : "false",
        static_cast<unsigned long long>(s.graph_builds),
        s.graph_build_total_ms,
        s.last_num_nodes,
        s.last_num_global_portals,
        static_cast<unsigned long long>(s.country_matrix_builds),
        static_cast<unsigned long long>(s.country_snap_dedup_hits),
        static_cast<unsigned long long>(s.country_snap_unsupported),
        static_cast<unsigned long long>(s.queries_weighted_fast),
        static_cast<unsigned long long>(s.queries_hops_fast),
        static_cast<unsigned long long>(s.queries_alwaysbp_fast),
        static_cast<unsigned long long>(s.queries_zero_bypasses),
        static_cast<unsigned long long>(s.queries_fallback),
        static_cast<unsigned long long>(s.dst_cache_hits),
        static_cast<unsigned long long>(s.dst_cache_misses),
        static_cast<unsigned long long>(s.queries_bidir_cold),
        static_cast<unsigned long long>(s.queries_resumable_promoted),
        static_cast<unsigned long long>(s.lpt_dispatches),
        static_cast<unsigned long long>(s.lpt_countries_sorted),
        static_cast<unsigned long long>(s.tpt1_worker_only_dispatches),
        static_cast<unsigned long long>(s.diplo_chunks_total),
        static_cast<unsigned long long>(s.diplo_tls_propagated),
        static_cast<unsigned long long>(s.verify_limit),
        static_cast<unsigned long long>(s.verify_checked),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts
