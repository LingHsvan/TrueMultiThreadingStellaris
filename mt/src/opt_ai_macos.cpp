#include "opt_ai.h"
#include "hook.h"
#include "pal/pal_env.h"
#include "pal/pal_platform.h"
#include "pal/pal_sync.h"
#include "pal/pal_thread.h"
#include "pal/pal_time.h"
#include "target_detect.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <memory>
#include <new>
#include <vector>

namespace mts {

// ============================================================================
// Audited Stellaris Cygnus v4.5.2 (9776) macOS ARM64 AI Simulation RVAs
// (Relative to MH_EXECUTE __TEXT vmaddr 0x100000000; every prologue, global,
//  TLV descriptor, and libc++ struct offset verified against stellaris.orig)
// ============================================================================
namespace cygnus_ai_rva {

// 7 Audited ARM64 Hook Targets (all in LC_FUNCTION_STARTS, 4B aligned, 0 PC-rel/ret in 16B)
inline constexpr uint32_t kGetBypassDistWeighted  = 0x002a56d8u; // GetBypassPathInfoInternal<SCountryBypassValidator, CostFuncBase, false>
inline constexpr uint32_t kGetBypassDistHops      = 0x002a59a0u; // GetBypassPathInfoInternal<SCountryBypassValidator, StaticCostFunc, false>
inline constexpr uint32_t kGetBypassDistAlwaysBp  = 0x002a5f30u; // GetBypassPathInfoInternal<SCountryClaimBypassValidator, StaticCostFunc, false>
inline constexpr uint32_t kComputeNearestBypass   = 0x00577690u; // CreateDistanceToBypassCache (topology epoch bump)
inline constexpr uint32_t kUpdateAIParallel       = 0x00f2d884u; // UpdateAIParallel(CCountryAI**, int)
inline constexpr uint32_t kAiParallelRenderTpt1   = 0x00f2ed60u; // TaskParallelForRenderFrameIfNeeded<CUpdateAIFunctor>
inline constexpr uint32_t kDiploParallelChunk     = 0x00f29e6cu; // MakeAIDiplomaticAction::$_3::operator()(range)

inline constexpr uint8_t kSigGetBypassDistWeighted[16] = {
    0xff, 0x83, 0x02, 0xd1, 0xfa, 0x67, 0x05, 0xa9,
    0xf8, 0x5f, 0x06, 0xa9, 0xf6, 0x57, 0x07, 0xa9
};
inline constexpr uint8_t kSigGetBypassDistHops[16] = {
    0xff, 0x83, 0x02, 0xd1, 0xfa, 0x67, 0x05, 0xa9,
    0xf8, 0x5f, 0x06, 0xa9, 0xf6, 0x57, 0x07, 0xa9
};
inline constexpr uint8_t kSigGetBypassDistAlwaysBp[16] = {
    0xff, 0x83, 0x02, 0xd1, 0xfa, 0x67, 0x05, 0xa9,
    0xf8, 0x5f, 0x06, 0xa9, 0xf6, 0x57, 0x07, 0xa9
};
inline constexpr uint8_t kSigComputeNearestBypass[16] = {
    0xfc, 0x6f, 0xba, 0xa9, 0xfa, 0x67, 0x01, 0xa9,
    0xf8, 0x5f, 0x02, 0xa9, 0xf6, 0x57, 0x03, 0xa9
};
inline constexpr uint8_t kSigUpdateAIParallel[16] = {
    0xff, 0x43, 0x02, 0xd1, 0xf8, 0x5f, 0x05, 0xa9,
    0xf6, 0x57, 0x06, 0xa9, 0xf4, 0x4f, 0x07, 0xa9
};
inline constexpr uint8_t kSigAiParallelRenderTpt1[16] = {
    0xfa, 0x67, 0xbb, 0xa9, 0xf8, 0x5f, 0x01, 0xa9,
    0xf6, 0x57, 0x02, 0xa9, 0xf4, 0x4f, 0x03, 0xa9
};
inline constexpr uint8_t kSigDiploParallelChunk[16] = {
    0xff, 0xc3, 0x01, 0xd1, 0xfc, 0x6f, 0x01, 0xa9,
    0xfa, 0x67, 0x02, 0xa9, 0xf8, 0x5f, 0x03, 0xa9
};

// Audited Stellaris globals (Cygnus v4.5.2 ARM64)
inline constexpr uint32_t kGalacticObjectPoolPtr  = 0x032a2768u; // TPdxRef<CGalacticObject>::_pDatabase
inline constexpr uint32_t kNullGalacticObjectPtr  = 0x032a2680u; // TPdxNullObject<CGalacticObject>::_pInstance
inline constexpr uint32_t kBypassPoolPtr          = 0x032a2f40u; // TPdxRef<CBypass>::_pDatabase
inline constexpr uint32_t kNullBypassPtr          = 0x032a2f48u; // TPdxNullObject<CBypass>::_pInstance
inline constexpr uint32_t kCountryPoolPtr         = 0x032a1f00u; // TPdxRef<CCountry>::_pDatabase
inline constexpr uint32_t kNullCountryPtr         = 0x032a1f08u; // TPdxNullObject<CCountry>::_pInstance
inline constexpr uint32_t kGameStatePtr           = 0x032ed460u; // _g_CurrentGameState
inline constexpr uint32_t kGlobalDistCache        = 0x032a79a0u; // CGalacticMapCache::_Distances (+0x18 = dist_mat)
inline constexpr uint32_t kHyperlaneBaseCostPtr   = 0x032ebf18u; // NDefines::NShip::HYPERLANE_WINDUP
inline constexpr uint32_t kHyperlaneBaseSpeedPtr  = 0x032ebf38u; // NDefines::NShip::HYPERDRIVE_INTERSTELLAR_TRAVEL_SPEED
inline constexpr uint32_t kGlobalAiOpinionCache   = 0x03329218u; // NOpinionCache::g_pSharedCache
inline constexpr uint32_t kTicksPerTurnGlobal     = 0x032aa344u; // _g_nTicksPerTurn
inline constexpr uint32_t kFrameSmoothingGlobal   = 0x032aa348u; // _g_bFrameSmoothing

// Audited native helpers
inline constexpr uint32_t kGetNumTaskThreads      = 0x0256a8c8u; // GetNumTaskThreads()
inline constexpr uint32_t kIsMainThread           = 0x02570b10u; // NThreads::IsMainThread()

// Audited Mach-O __DATA,__thread_vars & __thread_ptrs for NOpinionCache::g_SharedCacheEnabled
inline constexpr uint32_t kTlvOpinionSharedDesc   = 0x032c8d60u; // NOpinionCache::CPdxThreadLocal_g_SharedCacheEnabled_
inline constexpr uint32_t kTlvOpinionSharedPtr    = 0x032c9088u; // __thread_ptrs slot used by 0x009beb90

// Audited CEntityPool offsets
inline constexpr size_t   kPoolSlotsOffset        = 0x18u;
inline constexpr size_t   kPoolCapacityOffset     = 0x20u;
inline constexpr size_t   kPoolMaxIdOffset        = 0x24u;

// Audited CGalacticDistanceCache offsets (at kGlobalDistCache)
inline constexpr size_t   kDistCacheValuesDataOff = 0x20u;       // dist_mat.values.data
inline constexpr size_t   kDistCacheValuesSizeOff = 0x2cu;       // dist_mat.values.size

// Audited CGalacticObject offsets
inline constexpr size_t   kGalObjHandleOffset     = 0x08u;
inline constexpr size_t   kGalObjHyperDataOffset  = 0x588u;
inline constexpr size_t   kGalObjHyperCntOffset   = 0x594u;
inline constexpr size_t   kHyperlaneStride        = 0x20u;
inline constexpr size_t   kHyperlaneTargetOffset  = 0x08u;
inline constexpr size_t   kHyperlaneWeightOffset  = 0x10u;
inline constexpr size_t   kGalObjBpDataOffset     = 0x5a8u;
inline constexpr size_t   kGalObjBpCntOffset      = 0x5b4u;

// Audited CBypass & CBypassType offsets
inline constexpr size_t   kBypassHandleOffset     = 0x08u;
inline constexpr size_t   kBypassConnDataOffset   = 0x40u;
inline constexpr size_t   kBypassConnCntOffset    = 0x4cu;
inline constexpr size_t   kBypassTypePtrOffset    = 0x50u;
inline constexpr size_t   kBypassSystemOffset     = 0x78u;
inline constexpr size_t   kBpTypeWindupOffset     = 0x528u;      // CBypassType::GetWindupTicks (0x000fc8e0)
inline constexpr size_t   kBpTypeWinddownOffset   = 0x52cu;      // CBypassType::GetWinddownTicks (0x000fee70)
inline constexpr size_t   kBpTypeAlwaysFlagOff    = 0x54eu;      // SCountryClaimBypassValidator (0x002f1a84)

// Audited CGameState offsets
inline constexpr size_t   kGameStateAllBpDataOff  = 0x758u;      // CCountry::UpdateAvailableBypasses (0x002453b8)
inline constexpr size_t   kGameStateAllBpCntOff   = 0x764u;      // CCountry::UpdateAvailableBypasses (0x002453ac)

// Audited CCountryAI & CCountry offsets (Apple Clang libc++ layout)
inline constexpr size_t   kAiCountryHandleOffset  = 0x3a0u;      // CCountryAI::GetCountry (0x00dfa938)
inline constexpr size_t   kCountryHandleOffset    = 0x20u;       // CCountryAI::GetCountry (0x00dfa95c)
inline constexpr size_t   kCountryColoniesCntOff  = 0x2604u;     // CCountry::GetColoniesAmount (0x0029b0c4)
inline constexpr size_t   kCountryWarsCntOffset   = 0x2a9cu;     // CCountry::IsInAnyWar (0x00238480)
inline constexpr size_t   kCountryFleetsCntOff    = 0x2b8cu;     // CAlertFleetSubmanager::Update (0x012400ec)
inline constexpr size_t   kCountryUsableBpData    = 0x33a8u;     // ValidateAdjacency (0x002ed210)
inline constexpr size_t   kCountryUsableBpCnt     = 0x33b4u;     // GetBypassPathInfoInternal (0x002a56f4)

} // namespace cygnus_ai_rva

namespace {

constexpr AiHookVerifyEntry kAiVerifyTable[] = {
    { "GetBypassDistWeighted", cygnus_ai_rva::kGetBypassDistWeighted, cygnus_ai_rva::kSigGetBypassDistWeighted, sizeof(cygnus_ai_rva::kSigGetBypassDistWeighted), false },
    { "GetBypassDistHops",     cygnus_ai_rva::kGetBypassDistHops,     cygnus_ai_rva::kSigGetBypassDistHops,     sizeof(cygnus_ai_rva::kSigGetBypassDistHops),     false },
    { "GetBypassDistAlwaysBp", cygnus_ai_rva::kGetBypassDistAlwaysBp, cygnus_ai_rva::kSigGetBypassDistAlwaysBp, sizeof(cygnus_ai_rva::kSigGetBypassDistAlwaysBp), false },
    { "ComputeNearestBypass",  cygnus_ai_rva::kComputeNearestBypass,  cygnus_ai_rva::kSigComputeNearestBypass,  sizeof(cygnus_ai_rva::kSigComputeNearestBypass),  false },
    { "UpdateAIParallel",      cygnus_ai_rva::kUpdateAIParallel,      cygnus_ai_rva::kSigUpdateAIParallel,      sizeof(cygnus_ai_rva::kSigUpdateAIParallel),      false },
    { "AiParallelRenderTpt1",  cygnus_ai_rva::kAiParallelRenderTpt1,  cygnus_ai_rva::kSigAiParallelRenderTpt1,  sizeof(cygnus_ai_rva::kSigAiParallelRenderTpt1),  false },
    { "DiploParallelChunk",    cygnus_ai_rva::kDiploParallelChunk,    cygnus_ai_rva::kSigDiploParallelChunk,    sizeof(cygnus_ai_rva::kSigDiploParallelChunk),    false },
};

constexpr uint32_t kMaxAiThreads    = 256u;
constexpr uint32_t kMaxCountrySlots = 2048u;

struct MachoTlvDescriptor {
    void* (*thunk)(MachoTlvDescriptor*);
    uintptr_t key;
    uintptr_t offset;
};

static inline void* resolve_tlv_var(uintptr_t exe_base, uint32_t ptr_slot_rva, uint32_t desc_rva) noexcept {
    if (!exe_base) return nullptr;
    auto* desc = *reinterpret_cast<MachoTlvDescriptor* const*>(exe_base + ptr_slot_rva);
    if (!desc) {
        desc = reinterpret_cast<MachoTlvDescriptor*>(exe_base + desc_rva);
    }
    if (!desc || !desc->thunk) {
        return nullptr;
    }
    return desc->thunk(desc);
}

static inline uint64_t fnv1a_mix_u64(uint64_t h, uint64_t v) noexcept {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

static inline double elapsed_ms_from_qpc(uint64_t dt_qpc, uint64_t freq) noexcept {
    if (freq == 0u || dt_qpc == 0u) {
        return 0.0;
    }
    return static_cast<double>(dt_qpc) * 1000.0 / static_cast<double>(freq);
}

} // namespace

// ============================================================================
// Pure, Unit-Testable Core Implementations (shared with Windows opt_ai.cpp)
// ============================================================================

#include "kernels/ai_kernel.inl"

size_t get_ai_verify_table(const AiHookVerifyEntry** out_entries) {
    if (out_entries) {
        *out_entries = kAiVerifyTable;
    }
    return sizeof(kAiVerifyTable) / sizeof(kAiVerifyTable[0]);
}

// ============================================================================
// Production Runtime State & ARM64 Detours
// ============================================================================
namespace {

// On AAPCS64, 16-byte AiDistResult (SDistanceJumpInfo) is returned by value in (x0, x1).
using GetBypassDistFn        = AiDistResult (*)(void* country, void* src, void* dst, int32_t path_type);
using ComputeNearestBypassFn = void (*)(void* systems_view, void* dist_mat, void* out_bypass);
using UpdateAIParallelFn     = void (*)(void** arr, int32_t count);
using AiParallelRenderTpt1Fn = void (*)(const void* desc32, const void* functor, const void* src_loc);
using DiploParallelChunkFn   = void (*)(const void* functor, uint32_t begin, uint32_t end);
using GetNumTaskThreadsFn    = int32_t (*)();
using IsMainThreadFn         = uint8_t (*)();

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

struct alignas(MTS_CACHELINE_SIZE) CountryPortalSlot {
    MtsLock                                      lock{};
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
    uint64_t  qpc_freq         = 1000000000ULL;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;

    // pthread_key_t TSD + 128B-aligned AiThreadCache slots (no C++ thread_local!)
    MtsTlsKey               tls_key{};
    std::atomic<uint32_t>   thread_count { 0u };
    AiThreadCache*          threads      = nullptr;

    // Topology & immutable snapshot lifecycle
    std::atomic<uint64_t>              topology_epoch   { 1u };
    std::atomic<uint64_t>              ai_tick_gen      { 0u };
    std::atomic<uint32_t>              in_update_ai     { 0u };
    std::atomic<uint64_t>              tls_cache_gen    { 1u };
    std::atomic<GalaxyHyperlaneGraph*> active_graph     { nullptr };
    MtsLock                            graph_build_lock {};

    // Cross-country shared snapshot deduplication pool
    MtsLock                              shared_snap_lock  {};
    uint64_t                             shared_pool_epoch = 0;
    std::vector<SharedSnapshotPoolEntry> shared_snap_pool;

    // Retired immutable snapshots freed ONLY at single-threaded UpdateAI entry or shutdown
    MtsLock                                                   retire_lock{};
    std::vector<GalaxyHyperlaneGraph*>                        retired_graphs;
    std::vector<std::shared_ptr<const CountryBypassSnapshot>> retired_country_snaps;

    CountryPortalSlot country_slots[kMaxCountrySlots];

    // Global telemetry
    std::atomic<uint64_t> graph_builds                { 0u };
    std::atomic<uint64_t> graph_build_qpc_total       { 0u };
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
    GetBypassDistFn        orig_dist_weighted      = nullptr;
    GetBypassDistFn        orig_dist_hops          = nullptr;
    GetBypassDistFn        orig_dist_alwaysbp      = nullptr;
    ComputeNearestBypassFn orig_nearest_bypass     = nullptr;
    UpdateAIParallelFn     orig_update_ai_parallel = nullptr;
    AiParallelRenderTpt1Fn orig_ai_render_tpt1     = nullptr;
    DiploParallelChunkFn   orig_diplo_chunk        = nullptr;
};

AiRuntimeState g_ai{};

static inline AiThreadCache* get_ai_tls_fast() noexcept {
    return static_cast<AiThreadCache*>(g_ai.tls_key.get());
}

static AiThreadCache* get_or_alloc_ai_tls() noexcept {
    AiThreadCache* tc = get_ai_tls_fast();
    if (tc) {
        return tc;
    }
    if (!g_ai.tls_key.valid() || !g_ai.threads) {
        return nullptr;
    }
    uint32_t cur = g_ai.thread_count.load(std::memory_order_relaxed);
    while (cur < kMaxAiThreads) {
        if (g_ai.thread_count.compare_exchange_weak(
                cur, cur + 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            tc = &g_ai.threads[cur];
            g_ai.tls_key.set(tc);
            return tc;
        }
    }
    return nullptr;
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
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + cygnus_ai_rva::kPoolCapacityOffset);
    if (idx >= cap) {
        return nullptr;
    }
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + cygnus_ai_rva::kPoolSlotsOffset);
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
    const uint32_t handle = *reinterpret_cast<const uint32_t*>(sys_ptr + cygnus_ai_rva::kGalObjHandleOffset);
    const uint32_t idx    = handle & 0x00FFFFFFu;
    if (idx >= static_cast<uint32_t>(num_nodes)) {
        return false;
    }
    const uint8_t* resolved = lookup_pool_entity(gal_pool, handle, cygnus_ai_rva::kGalObjHandleOffset, null_gal);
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
    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kNullBypassPtr);
    if (!gal_pool) {
        return false;
    }

    const uint32_t cap    = *reinterpret_cast<const uint32_t*>(gal_pool + cygnus_ai_rva::kPoolCapacityOffset);
    const int32_t  max_id = *reinterpret_cast<const int32_t*>(gal_pool + cygnus_ai_rva::kPoolMaxIdOffset);
    const int32_t  n      = max_id + 1;
    if (n <= 0 || n > kAiMaxApspNodes || static_cast<uint32_t>(n) > cap) {
        return false;
    }
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(gal_pool + cygnus_ai_rva::kPoolSlotsOffset);
    if (!slots) {
        return false;
    }

    const int64_t base_cost  = *reinterpret_cast<const int64_t*>(exe_base + cygnus_ai_rva::kHyperlaneBaseCostPtr);
    const int64_t base_speed = *reinterpret_cast<const int64_t*>(exe_base + cygnus_ai_rva::kHyperlaneBaseSpeedPtr);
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
        const uint32_t sys_handle = *reinterpret_cast<const uint32_t*>(sys + cygnus_ai_rva::kGalObjHandleOffset);
        if ((sys_handle & 0x00FFFFFFu) != static_cast<uint32_t>(u)) {
            continue;
        }

        const int32_t hcnt = *reinterpret_cast<const int32_t*>(sys + cygnus_ai_rva::kGalObjHyperCntOffset);
        if (hcnt > 0) {
            const uint8_t* hdata = *reinterpret_cast<const uint8_t* const*>(sys + cygnus_ai_rva::kGalObjHyperDataOffset);
            if (!hdata) {
                return false;
            }
            tmp_edges.clear();
            for (int32_t i = 0; i < hcnt; ++i) {
                const uint8_t* eptr = hdata + static_cast<size_t>(i) * cygnus_ai_rva::kHyperlaneStride;
                const uint32_t th   = *reinterpret_cast<const uint32_t*>(eptr + cygnus_ai_rva::kHyperlaneTargetOffset);
                const uint32_t tidx = th & 0x00FFFFFFu;
                if (tidx >= static_cast<uint32_t>(n) || tidx == static_cast<uint32_t>(u)) {
                    continue;
                }
                const uint8_t* tsys = lookup_pool_entity(gal_pool, th, cygnus_ai_rva::kGalObjHandleOffset, null_gal);
                if (!tsys) {
                    continue;
                }
                const int64_t raw_w = *reinterpret_cast<const int64_t*>(eptr + cygnus_ai_rva::kHyperlaneWeightOffset);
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

        const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + cygnus_ai_rva::kGalObjBpCntOffset);
        if (bcnt > 0) {
            has_portal[static_cast<size_t>(u)] = 1u;
            const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + cygnus_ai_rva::kGalObjBpDataOffset);
            if (bdata && bp_pool) {
                for (int32_t bi = 0; bi < bcnt; ++bi) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, bdata[bi], cygnus_ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(bp + cygnus_ai_rva::kBypassConnCntOffset);
                    const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + cygnus_ai_rva::kBypassConnDataOffset);
                    if (ccnt > 0 && cdata) {
                        for (int32_t ci = 0; ci < ccnt; ++ci) {
                            const uint8_t* dbp = lookup_pool_entity(bp_pool, cdata[ci], cygnus_ai_rva::kBypassHandleOffset, null_bp);
                            if (!dbp) continue;
                            const uint32_t dsh = *reinterpret_cast<const uint32_t*>(dbp + cygnus_ai_rva::kBypassSystemOffset);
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
    const auto*    dc_base     = reinterpret_cast<const uint8_t*>(g_ai.exe_base + cygnus_ai_rva::kGlobalDistCache);
    const void*    cur_dm_data = *reinterpret_cast<const void* const*>(dc_base + cygnus_ai_rva::kDistCacheValuesDataOff);
    const int32_t  cur_dm_size = *reinterpret_cast<const int32_t*>(dc_base + cygnus_ai_rva::kDistCacheValuesSizeOff);
    const int64_t  cur_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + cygnus_ai_rva::kHyperlaneBaseCostPtr);
    const int64_t  cur_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + cygnus_ai_rva::kHyperlaneBaseSpeedPtr);

    GalaxyHyperlaneGraph* g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->epoch == cur_epoch &&
        g->dist_mat_data == cur_dm_data &&
        g->dist_mat_size == cur_dm_size &&
        g->base_cost_global == cur_bcost &&
        g->base_speed_global == cur_bspeed) {
        return g;
    }

    MtsUniqueLock lk(g_ai.graph_build_lock);
    const uint64_t locked_epoch   = g_ai.topology_epoch.load(std::memory_order_acquire);
    const void*    locked_dm_data = *reinterpret_cast<const void* const*>(dc_base + cygnus_ai_rva::kDistCacheValuesDataOff);
    const int32_t  locked_dm_size = *reinterpret_cast<const int32_t*>(dc_base + cygnus_ai_rva::kDistCacheValuesSizeOff);
    const int64_t  locked_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + cygnus_ai_rva::kHyperlaneBaseCostPtr);
    const int64_t  locked_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + cygnus_ai_rva::kHyperlaneBaseSpeedPtr);

    g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->epoch == locked_epoch &&
        g->dist_mat_data == locked_dm_data &&
        g->dist_mat_size == locked_dm_size &&
        g->base_cost_global == locked_bcost &&
        g->base_speed_global == locked_bspeed) {
        return g;
    }

    const uint64_t t0 = mts_qpc_now();
    AiHyperlaneGraphInput input{};
    int64_t extracted_cost  = 0;
    int64_t extracted_speed = 0;
    if (!extract_stellaris_hyperlane_input(g_ai.exe_base, &extracted_cost, &extracted_speed, &input)) {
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
        return nullptr;
    }

    const uint64_t t1 = mts_qpc_now();
    GalaxyHyperlaneGraph* prev = g_ai.active_graph.exchange(fresh, std::memory_order_acq_rel);
    if (prev) {
        MtsUniqueLock rlk(g_ai.retire_lock);
        g_ai.retired_graphs.push_back(prev);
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
                    elapsed_ms_from_qpc(t1 - t0, g_ai.qpc_freq));
    }

    return fresh;
}

static inline bool sys_contains_bypass(const uint8_t* sys, uint32_t bp_handle) noexcept {
    const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + cygnus_ai_rva::kGalObjBpCntOffset);
    if (bcnt <= 0) {
        return false;
    }
    const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + cygnus_ai_rva::kGalObjBpDataOffset);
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

static uint64_t compute_country_bypass_hash(
    uintptr_t      exe_base,
    uint64_t       graph_epoch,
    const uint8_t* country,
    bool           allow_always_flag)
{
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + cygnus_ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + cygnus_ai_rva::kCountryUsableBpCnt);
    const uint8_t*  bp_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kBypassPoolPtr);
    const uint8_t*  null_bp = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kNullBypassPtr);

    uint64_t h = 14695981039346656037ULL;
    h = fnv1a_mix_u64(h, graph_epoch);
    h = fnv1a_mix_u64(h, static_cast<uint64_t>(ub_cnt));
    h = fnv1a_mix_u64(h, allow_always_flag ? 1ULL : 0ULL);

    auto hash_bp = [&](uint32_t bph) {
        h = fnv1a_mix_u64(h, bph);
        const uint8_t* bp = lookup_pool_entity(bp_pool, bph, cygnus_ai_rva::kBypassHandleOffset, null_bp);
        if (!bp) return;
        const uint32_t sh   = *reinterpret_cast<const uint32_t*>(bp + cygnus_ai_rva::kBypassSystemOffset);
        const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + cygnus_ai_rva::kBypassTypePtrOffset);
        const int32_t  ccnt = *reinterpret_cast<const int32_t*>(bp + cygnus_ai_rva::kBypassConnCntOffset);
        h = fnv1a_mix_u64(h, sh);
        h = fnv1a_mix_u64(h, static_cast<uint64_t>(ccnt));
        if (type) {
            const uint64_t tinfo =
                static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + cygnus_ai_rva::kBpTypeWindupOffset)) |
                (static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + cygnus_ai_rva::kBpTypeWinddownOffset)) << 32u);
            h = fnv1a_mix_u64(h, tinfo);
            if (allow_always_flag) {
                h = fnv1a_mix_u64(h, *reinterpret_cast<const uint8_t*>(type + cygnus_ai_rva::kBpTypeAlwaysFlagOff));
            }
        }
        if (ccnt > 0) {
            const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + cygnus_ai_rva::kBypassConnDataOffset);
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
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kGameStatePtr);
        if (gs) {
            const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + cygnus_ai_rva::kGameStateAllBpDataOff);
            const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + cygnus_ai_rva::kGameStateAllBpCntOff);
            h = fnv1a_mix_u64(h, static_cast<uint64_t>(all_cnt));
            if (all_bp && all_cnt > 0) {
                for (int32_t i = 0; i < all_cnt; ++i) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, all_bp[i], cygnus_ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + cygnus_ai_rva::kBypassTypePtrOffset);
                    if (type && *reinterpret_cast<const uint8_t*>(type + cygnus_ai_rva::kBpTypeAlwaysFlagOff) != 0u) {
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
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + cygnus_ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + cygnus_ai_rva::kCountryUsableBpCnt);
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

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kNullBypassPtr);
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
        const uint8_t* src_bp = lookup_pool_entity(bp_pool, src_bph, cygnus_ai_rva::kBypassHandleOffset, null_bp);
        if (!src_bp) return;

        const uint32_t src_sys_h = *reinterpret_cast<const uint32_t*>(src_bp + cygnus_ai_rva::kBypassSystemOffset);
        const uint32_t src_idx   = src_sys_h & 0x00FFFFFFu;
        if (src_idx >= static_cast<uint32_t>(n)) return;
        const uint8_t* src_sys = lookup_pool_entity(gal_pool, src_sys_h, cygnus_ai_rva::kGalObjHandleOffset, null_gal);
        if (!src_sys || !sys_contains_bypass(src_sys, src_bph)) return;

        const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(src_bp + cygnus_ai_rva::kBypassConnCntOffset);
        const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(src_bp + cygnus_ai_rva::kBypassConnDataOffset);
        if (ccnt <= 0 || !cdata) return;

        for (int32_t ci = 0; ci < ccnt; ++ci) {
            const uint32_t dst_bph = cdata[ci];
            if (!force_always && !sorted_array_contains(sorted_ub, ub_cnt, dst_bph)) {
                continue;
            }
            const uint8_t* dst_bp = lookup_pool_entity(bp_pool, dst_bph, cygnus_ai_rva::kBypassHandleOffset, null_bp);
            if (!dst_bp) continue;

            const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + cygnus_ai_rva::kBypassSystemOffset);
            const uint32_t dst_idx   = dst_sys_h & 0x00FFFFFFu;
            if (dst_idx >= static_cast<uint32_t>(n) || dst_idx == src_idx) continue;
            const uint8_t* dst_sys = lookup_pool_entity(gal_pool, dst_sys_h, cygnus_ai_rva::kGalObjHandleOffset, null_gal);
            if (!dst_sys) continue;

            int64_t w_cost = ai_rva::kFixedOne;
            const uint8_t* dst_type = *reinterpret_cast<const uint8_t* const*>(dst_bp + cygnus_ai_rva::kBypassTypePtrOffset);
            if (dst_type) {
                const int32_t windup   = *reinterpret_cast<const int32_t*>(dst_type + cygnus_ai_rva::kBpTypeWindupOffset);
                const int32_t winddown = *reinterpret_cast<const int32_t*>(dst_type + cygnus_ai_rva::kBpTypeWinddownOffset);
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
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kGameStatePtr);
        if (!gs) {
            return false;
        }
        const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + cygnus_ai_rva::kGameStateAllBpDataOff);
        const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + cygnus_ai_rva::kGameStateAllBpCntOff);
        if (!all_bp || all_cnt <= 0) {
            return true;
        }
        for (int32_t i = 0; i < all_cnt; ++i) {
            const uint32_t bph = all_bp[i];
            const uint8_t* bp  = lookup_pool_entity(bp_pool, bph, cygnus_ai_rva::kBypassHandleOffset, null_bp);
            if (!bp) continue;
            const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + cygnus_ai_rva::kBypassTypePtrOffset);
            const bool is_always = (type != nullptr) &&
                                   (*reinterpret_cast<const uint8_t*>(type + cygnus_ai_rva::kBpTypeAlwaysFlagOff) != 0u);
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
    const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + cygnus_ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
    if (cid >= kMaxCountrySlots) {
        return nullptr;
    }

    CountryPortalSlot& slot = g_ai.country_slots[cid];
    auto& atomic_ptr = allow_always_flag ? slot.snap_always_bp : slot.snap_standard;
    auto& slot_tgen  = allow_always_flag ? slot.tick_gen_always : slot.tick_gen_std;

    const bool     in_ai    = (g_ai.in_update_ai.load(std::memory_order_acquire) != 0u);
    const uint64_t cur_tgen = in_ai ? g_ai.ai_tick_gen.load(std::memory_order_acquire) : 0u;

    const CountryBypassSnapshot* cur = nullptr;
    if (in_ai && slot_tgen.load(std::memory_order_acquire) == cur_tgen) {
        cur = atomic_ptr.load(std::memory_order_acquire);
        if (cur && cur->graph_epoch == graph.epoch) {
            return cur;
        }
    } else {
        cur = atomic_ptr.load(std::memory_order_acquire);
    }

    const uint64_t bhash = compute_country_bypass_hash(g_ai.exe_base, graph.epoch, country, allow_always_flag);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            slot_tgen.store(cur_tgen, std::memory_order_release);
        }
        return cur;
    }

    MtsUniqueLock slk(slot.lock);
    cur = atomic_ptr.load(std::memory_order_acquire);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            slot_tgen.store(cur_tgen, std::memory_order_release);
        }
        return cur;
    }

    std::vector<uint32_t> sorted_ub;
    read_country_sorted_usable_bypasses(country, &sorted_ub);

    std::shared_ptr<const CountryBypassSnapshot> chosen;
    bool dedup_hit = false;

    {
        MtsUniqueLock plk(g_ai.shared_snap_lock);
        if (g_ai.shared_pool_epoch != graph.epoch) {
            if (!g_ai.shared_snap_pool.empty()) {
                MtsUniqueLock rlk(g_ai.retire_lock);
                for (auto& old_e : g_ai.shared_snap_pool) {
                    if (old_e.snap) {
                        g_ai.retired_country_snaps.push_back(std::move(old_e.snap));
                    }
                }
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
    }

    if (dedup_hit && chosen) {
        g_ai.country_snap_dedup_hits.fetch_add(1u, std::memory_order_relaxed);
    } else {
        auto fresh_mut = std::make_shared<CountryBypassSnapshot>();
        std::vector<AiDirectedBypassEdge> edges;
        const bool build_weighted = !allow_always_flag;

        if (!extract_country_bypass_edges(g_ai.exe_base, graph, sorted_ub, allow_always_flag, &edges) ||
            !build_country_bypass_snapshot(graph, edges, build_weighted, fresh_mut.get()))
        {
            fresh_mut->snap_uid    = detail_ai::g_next_snap_uid.fetch_add(1u, std::memory_order_relaxed);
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

            MtsUniqueLock plk(g_ai.shared_snap_lock);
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
        }
    }

    auto& owned_ref = allow_always_flag ? slot.owned_always_bp : slot.owned_standard;
    std::shared_ptr<const CountryBypassSnapshot> prev_owned = std::move(owned_ref);
    owned_ref = chosen;

    const CountryBypassSnapshot* raw_chosen = chosen.get();
    atomic_ptr.store(raw_chosen, std::memory_order_release);
    if (in_ai) {
        slot_tgen.store(cur_tgen, std::memory_order_release);
    }

    if (prev_owned) {
        MtsUniqueLock rlk(g_ai.retire_lock);
        g_ai.retired_country_snaps.push_back(std::move(prev_owned));
    }

    return raw_chosen;
}

static void gc_retired_snapshots_single_threaded() {
    MtsUniqueLock rlk(g_ai.retire_lock);
    const bool had_any = !g_ai.retired_graphs.empty() || !g_ai.retired_country_snaps.empty();
    if (had_any) {
        g_ai.tls_cache_gen.fetch_add(1u, std::memory_order_acq_rel);
        for (GalaxyHyperlaneGraph* p : g_ai.retired_graphs) {
            delete p;
        }
        g_ai.retired_graphs.clear();
        g_ai.retired_country_snaps.clear();
    }
}

enum class BypassQueryMode : uint8_t {
    Weighted = 0,
    Hops     = 1,
    AlwaysBp = 2
};

static AiDistResult handle_bypass_dist_query(
    BypassQueryMode mode,
    GetBypassDistFn orig_fn,
    void*           country_v,
    void*           src_v,
    void*           dst_v,
    int32_t         path_type)
{
    if (!country_v || !src_v || !dst_v) {
        return orig_fn(country_v, src_v, dst_v, path_type);
    }
    if (path_type != 0) {
        if (AiThreadCache* tc = get_or_alloc_ai_tls()) ++tc->queries_fallback;
        return orig_fn(country_v, src_v, dst_v, path_type);
    }

    const auto*    country = static_cast<const uint8_t*>(country_v);
    AiThreadCache* tc      = get_or_alloc_ai_tls();

    if (*reinterpret_cast<const int32_t*>(country + cygnus_ai_rva::kCountryUsableBpCnt) == 0) {
        if (tc) ++tc->queries_zero_bypasses;
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }

    const GalaxyHyperlaneGraph* graph = get_or_build_active_graph();
    if (!graph) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, src_v, dst_v, path_type);
    }

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + cygnus_ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + cygnus_ai_rva::kNullGalacticObjectPtr);

    int32_t src_idx = -1;
    int32_t dst_idx = -1;
    if (!is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(src_v), graph->num_nodes, &src_idx) ||
        !is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(dst_v), graph->num_nodes, &dst_idx)) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, src_v, dst_v, path_type);
    }

    if (src_idx == dst_idx) {
        if (tc) {
            if (mode == BypassQueryMode::Weighted) ++tc->queries_weighted_fast;
            else if (mode == BypassQueryMode::Hops) ++tc->queries_hops_fast;
            else ++tc->queries_alwaysbp_fast;
        }
        return { 0LL, 0u, 0u, 0u };
    }

    const bool allow_always = (mode == BypassQueryMode::AlwaysBp);
    const CountryBypassSnapshot* snap = get_or_build_country_snapshot(*graph, country, allow_always);
    if (!snap || snap->unsupported) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, src_v, dst_v, path_type);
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

    if (g_ai.verify_limit > 0u) {
        const uint64_t slot_n = g_ai.verify_checked.load(std::memory_order_relaxed);
        if (slot_n < g_ai.verify_limit) {
            const uint64_t claimed = g_ai.verify_checked.fetch_add(1u, std::memory_order_relaxed);
            if (claimed < g_ai.verify_limit) {
                const AiDistResult van_res = orig_fn(country_v, src_v, dst_v, path_type);
                if (fast_res.dist != van_res.dist || fast_res.hops != van_res.hops) {
                    g_ai.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                    const uint32_t log_id = g_ai.verify_logged.fetch_add(1u, std::memory_order_relaxed);
                    if (log_id < 16u && g_ai.log_fn) {
                        const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + cygnus_ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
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

    fast_res.pad0 = 0u;
    fast_res.pad1 = 0u;
    return fast_res;
}

static AiDistResult detour_get_bypass_dist_weighted(void* country, void* src, void* dst, int32_t path_type) {
    return handle_bypass_dist_query(BypassQueryMode::Weighted, g_ai.orig_dist_weighted, country, src, dst, path_type);
}

static AiDistResult detour_get_bypass_dist_hops(void* country, void* src, void* dst, int32_t path_type) {
    return handle_bypass_dist_query(BypassQueryMode::Hops, g_ai.orig_dist_hops, country, src, dst, path_type);
}

static AiDistResult detour_get_bypass_dist_alwaysbp(void* country, void* src, void* dst, int32_t path_type) {
    return handle_bypass_dist_query(BypassQueryMode::AlwaysBp, g_ai.orig_dist_alwaysbp, country, src, dst, path_type);
}

static void detour_compute_nearest_bypass(void* a1, void* a2, void* a3) {
    g_ai.topology_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_ai.orig_nearest_bypass(a1, a2, a3);
}

static uint64_t compute_ai_country_weight(uintptr_t exe_base, const void* ai_country_v) noexcept {
    if (!ai_country_v) {
        return 0u;
    }
    const auto*    ai_c     = static_cast<const uint8_t*>(ai_country_v);
    const uint32_t c_handle = *reinterpret_cast<const uint32_t*>(ai_c + cygnus_ai_rva::kAiCountryHandleOffset);
    const uint8_t* c_pool   = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kCountryPoolPtr);
    const uint8_t* null_c   = *reinterpret_cast<const uint8_t* const*>(exe_base + cygnus_ai_rva::kNullCountryPtr);
    const uint8_t* c        = lookup_pool_entity(c_pool, c_handle, cygnus_ai_rva::kCountryHandleOffset, null_c);
    if (!c) {
        return 0u;
    }

    int32_t colonies = *reinterpret_cast<const int32_t*>(c + cygnus_ai_rva::kCountryColoniesCntOff);
    int32_t wars     = *reinterpret_cast<const int32_t*>(c + cygnus_ai_rva::kCountryWarsCntOffset);
    int32_t fleets   = *reinterpret_cast<const int32_t*>(c + cygnus_ai_rva::kCountryFleetsCntOff);
    int32_t bypasses = *reinterpret_cast<const int32_t*>(c + cygnus_ai_rva::kCountryUsableBpCnt);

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

static bool is_interactive_midtick_main_thread(uintptr_t exe_base, int32_t* out_workers) noexcept {
    if (!exe_base) return false;
    if (*reinterpret_cast<const int32_t*>(exe_base + cygnus_ai_rva::kTicksPerTurnGlobal) != 1) {
        return false;
    }
    if (*reinterpret_cast<const uint8_t*>(exe_base + cygnus_ai_rva::kFrameSmoothingGlobal) == 0u) {
        return false;
    }
    const auto fn_is_main = reinterpret_cast<IsMainThreadFn>(exe_base + cygnus_ai_rva::kIsMainThread);
    if (!fn_is_main || fn_is_main() == 0u) {
        return false;
    }
    const auto fn_num_threads = reinterpret_cast<GetNumTaskThreadsFn>(exe_base + cygnus_ai_rva::kGetNumTaskThreads);
    const int32_t w = fn_num_threads ? fn_num_threads() : 0;
    if (out_workers) *out_workers = w;
    return w >= 2;
}

static void detour_update_ai_parallel(void** arr, int32_t count) {
    const uint32_t prev_depth = g_ai.in_update_ai.fetch_add(1u, std::memory_order_acq_rel);
    if (prev_depth == 0u) {
        gc_retired_snapshots_single_threaded();
        g_ai.ai_tick_gen.fetch_add(1u, std::memory_order_acq_rel);
    }

    if (g_ai.lpt_on && arr && count >= 2 && count <= 4096) {
        std::vector<uint64_t> weights(static_cast<size_t>(count));
        std::vector<int32_t>  order(static_cast<size_t>(count));
        std::vector<void*>    sorted_arr(static_cast<size_t>(count));

        for (int32_t i = 0; i < count; ++i) {
            weights[static_cast<size_t>(i)] = compute_ai_country_weight(g_ai.exe_base, arr[i]);
        }

        int32_t normal_workers = 0;
        const bool shield_main =
            (prev_depth == 0u) && is_interactive_midtick_main_thread(g_ai.exe_base, &normal_workers);
        const int32_t lead_light = (shield_main && count > normal_workers)
            ? (std::min)(2, count - normal_workers)
            : 0;

        if (lead_light > 0) {
            compute_tpt1_interactive_order(weights.data(), count, lead_light, order.data());
        } else {
            compute_lpt_order(weights.data(), count, order.data());
        }

        for (int32_t i = 0; i < count; ++i) {
            sorted_arr[static_cast<size_t>(i)] = arr[order[static_cast<size_t>(i)]];
        }

        g_ai.lpt_dispatches.fetch_add(1u, std::memory_order_relaxed);
        g_ai.lpt_countries_sorted.fetch_add(static_cast<uint64_t>(count), std::memory_order_relaxed);

        g_ai.orig_update_ai_parallel(sorted_arr.data(), count);
    } else {
        g_ai.orig_update_ai_parallel(arr, count);
    }

    g_ai.in_update_ai.fetch_sub(1u, std::memory_order_acq_rel);
}

static void detour_ai_parallel_render_tpt1(const void* desc32, const void* functor, const void* src_loc) {
    if (!desc32 || !functor) {
        g_ai.orig_ai_render_tpt1(desc32, functor, src_loc);
        return;
    }

    AiParallelForCtx32 local_ctx = *static_cast<const AiParallelForCtx32*>(desc32);
    const int32_t span = local_ctx.end - local_ctx.begin;
    int32_t normal_workers = 0;

    if (g_ai.in_update_ai.load(std::memory_order_acquire) > 0u &&
        span >= 2 &&
        span <= 4096 &&
        is_interactive_midtick_main_thread(g_ai.exe_base, &normal_workers))
    {
        const int32_t target_tasks = (std::max)(2, (std::min)(normal_workers, span));
        if (target_tasks < local_ctx.max_tasks) {
            local_ctx.max_tasks = target_tasks;
            g_ai.tpt1_worker_only_dispatches.fetch_add(1u, std::memory_order_relaxed);
            g_ai.orig_ai_render_tpt1(&local_ctx, functor, src_loc);
            return;
        }
    }

    g_ai.orig_ai_render_tpt1(desc32, functor, src_loc);
}

static void detour_diplo_parallel_chunk(const void* functor, uint32_t begin, uint32_t end) {
    AiThreadCache* tc = get_or_alloc_ai_tls();
    if (tc) {
        ++tc->diplo_chunks_total;
    }

    void* global_cache = *reinterpret_cast<void* const volatile*>(g_ai.exe_base + cygnus_ai_rva::kGlobalAiOpinionCache);
    if (!global_cache) {
        g_ai.orig_diplo_chunk(functor, begin, end);
        return;
    }

    auto* shared_enabled = static_cast<uint8_t*>(
        resolve_tlv_var(g_ai.exe_base, cygnus_ai_rva::kTlvOpinionSharedPtr, cygnus_ai_rva::kTlvOpinionSharedDesc));
    if (!shared_enabled) {
        g_ai.orig_diplo_chunk(functor, begin, end);
        return;
    }

    const uint8_t prev = *shared_enabled;
    if (prev == 0u) {
        *shared_enabled = 1u;
        if (tc) {
            ++tc->diplo_tls_propagated;
        }
        g_ai.orig_diplo_chunk(functor, begin, end);
        *shared_enabled = prev;
    } else {
        g_ai.orig_diplo_chunk(functor, begin, end);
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
    s.graph_build_total_ms        = elapsed_ms_from_qpc(g_ai.graph_build_qpc_total.load(std::memory_order_relaxed), g_ai.qpc_freq);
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
            g_ai.thread_count.load(std::memory_order_acquire),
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

    const bool master     = mts_env_bool("MTS_OPT_AI", false);
    const bool bypass_on  = mts_env_bool("MTS_OPT_AI_BYPASSDIST", master);
    const bool lpt_on     = mts_env_bool("MTS_OPT_AI_LPT", master);
    const bool opinion_on = mts_env_bool("MTS_OPT_AI_OPINIONTLS", master);

    if (!master && !bypass_on && !lpt_on && !opinion_on) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_AI=0)");
        return res;
    }

    res.enabled         = true;
    g_ai.enabled        = true;
    g_ai.bypass_dist_on = bypass_on;
    g_ai.lpt_on         = lpt_on;
    g_ai.opinion_tls_on = opinion_on;
    g_ai.exe_base       = ctx.exe_base;
    g_ai.physical_cores = ctx.physical_cores;
    g_ai.log_fn         = ctx.log_fn;
    g_ai.qpc_freq       = mts_qpc_freq();
    g_ai.hooks_ok       = 0u;
    g_ai.hooks_failed   = 0u;

    if (ctx.exe_base == 0u ||
        detect_stellaris_target(ctx.exe_base).target != StellarisTarget::V452_9776_MACOS) {
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "skipped (unrecognized host Mach-O target)");
        return res;
    }

    char verify_utf8[64] = {};
    if (mts_env_get("MTS_AI_VERIFY", verify_utf8, sizeof(verify_utf8))) {
        wchar_t wverify[64] = {};
        for (size_t i = 0; i + 1 < sizeof(verify_utf8) && verify_utf8[i] != '\0'; ++i) {
            wverify[i] = static_cast<wchar_t>(static_cast<unsigned char>(verify_utf8[i]));
        }
        g_ai.verify_limit = parse_ai_verify_limit(wverify);
    } else {
        g_ai.verify_limit = 0u;
    }

    void* raw_threads = nullptr;
    if (::posix_memalign(&raw_threads, MTS_CACHELINE_SIZE, sizeof(AiThreadCache) * kMaxAiThreads) == 0 && raw_threads) {
        auto* arr = static_cast<AiThreadCache*>(raw_threads);
        for (uint32_t i = 0u; i < kMaxAiThreads; ++i) {
            new (&arr[i]) AiThreadCache();
        }
        g_ai.threads = arr;
        g_ai.tls_key.init();
    }

    auto install = [&](const char* name, uint32_t rva, void* detour, void** orig, const uint8_t* sig, size_t sig_len) {
        if (mts_install_detour(name, ctx.exe_base + rva, detour, orig, sig, sig_len)) {
            ++g_ai.hooks_ok;
        } else {
            ++g_ai.hooks_failed;
        }
    };

    if (bypass_on) {
        install("GetBypassDistWeighted", cygnus_ai_rva::kGetBypassDistWeighted,
                reinterpret_cast<void*>(&detour_get_bypass_dist_weighted),
                reinterpret_cast<void**>(&g_ai.orig_dist_weighted),
                cygnus_ai_rva::kSigGetBypassDistWeighted, sizeof(cygnus_ai_rva::kSigGetBypassDistWeighted));
        install("GetBypassDistHops", cygnus_ai_rva::kGetBypassDistHops,
                reinterpret_cast<void*>(&detour_get_bypass_dist_hops),
                reinterpret_cast<void**>(&g_ai.orig_dist_hops),
                cygnus_ai_rva::kSigGetBypassDistHops, sizeof(cygnus_ai_rva::kSigGetBypassDistHops));
        install("GetBypassDistAlwaysBp", cygnus_ai_rva::kGetBypassDistAlwaysBp,
                reinterpret_cast<void*>(&detour_get_bypass_dist_alwaysbp),
                reinterpret_cast<void**>(&g_ai.orig_dist_alwaysbp),
                cygnus_ai_rva::kSigGetBypassDistAlwaysBp, sizeof(cygnus_ai_rva::kSigGetBypassDistAlwaysBp));
        install("ComputeNearestBypass", cygnus_ai_rva::kComputeNearestBypass,
                reinterpret_cast<void*>(&detour_compute_nearest_bypass),
                reinterpret_cast<void**>(&g_ai.orig_nearest_bypass),
                cygnus_ai_rva::kSigComputeNearestBypass, sizeof(cygnus_ai_rva::kSigComputeNearestBypass));
    }

    if (bypass_on || lpt_on) {
        install("UpdateAIParallel", cygnus_ai_rva::kUpdateAIParallel,
                reinterpret_cast<void*>(&detour_update_ai_parallel),
                reinterpret_cast<void**>(&g_ai.orig_update_ai_parallel),
                cygnus_ai_rva::kSigUpdateAIParallel, sizeof(cygnus_ai_rva::kSigUpdateAIParallel));
        install("AiParallelRenderTpt1", cygnus_ai_rva::kAiParallelRenderTpt1,
                reinterpret_cast<void*>(&detour_ai_parallel_render_tpt1),
                reinterpret_cast<void**>(&g_ai.orig_ai_render_tpt1),
                cygnus_ai_rva::kSigAiParallelRenderTpt1, sizeof(cygnus_ai_rva::kSigAiParallelRenderTpt1));
    }

    if (opinion_on) {
        install("DiploParallelChunk", cygnus_ai_rva::kDiploParallelChunk,
                reinterpret_cast<void*>(&detour_diplo_parallel_chunk),
                reinterpret_cast<void**>(&g_ai.orig_diplo_chunk),
                cygnus_ai_rva::kSigDiploParallelChunk, sizeof(cygnus_ai_rva::kSigDiploParallelChunk));
    }

    g_ai.installed   = (g_ai.hooks_ok > 0u && g_ai.hooks_failed == 0u);
    res.installed    = g_ai.installed;
    res.hooks_ok     = g_ai.hooks_ok;
    res.hooks_failed = g_ai.hooks_failed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "bypassdist=%d(bidir_csr) lpt=%d opiniontls=%d verify=%llu",
        bypass_on ? 1 : 0,
        lpt_on ? 1 : 0,
        opinion_on ? 1 : 0,
        static_cast<unsigned long long>(g_ai.verify_limit));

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

        {
            MtsUniqueLock plk(g_ai.shared_snap_lock);
            g_ai.shared_snap_pool.clear();
            g_ai.shared_pool_epoch = 0u;
        }

        gc_retired_snapshots_single_threaded();

        g_ai.tls_key.destroy();
        if (g_ai.threads) {
            const uint32_t nt = (std::min<uint32_t>)(
                g_ai.thread_count.exchange(0u, std::memory_order_acq_rel),
                kMaxAiThreads);
            for (uint32_t i = 0u; i < nt; ++i) {
                release_ai_thread_cache_scratch(&g_ai.threads[i]);
            }
            for (uint32_t i = 0u; i < kMaxAiThreads; ++i) {
                g_ai.threads[i].~AiThreadCache();
            }
            std::free(g_ai.threads);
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
