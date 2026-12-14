#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s7m_species_ethic.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace mts::s7m {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2, TimeDateStamp 0x6b12a621)
// ============================================================================
constexpr uint8_t kSigCountryGetUniqueBaseSpecies[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x89, 0x54
};
constexpr uint8_t kSigColonyFindPopGroup[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x7c, 0x24, 0x10, 0x4c, 0x8b
};
constexpr uint8_t kSigEthicCalcPopAttraction[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x55, 0x57
};
constexpr uint8_t kSigModNodeAddModifier[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48
};

constexpr S7MSpeciesEthicVerifyEntry kVerifyTable[] = {
    { "S7M1_CountryGetUniqueBaseSpecies", rva::kCountryGetUniqueBaseSpecies, kSigCountryGetUniqueBaseSpecies, sizeof(kSigCountryGetUniqueBaseSpecies), false },
    { "S7M2a_ColonyFindPopGroup",         rva::kColonyFindPopGroup,          kSigColonyFindPopGroup,          sizeof(kSigColonyFindPopGroup),          false },
    { "S7M2b_EthicCalcPopAttraction",     rva::kEthicCalcPopAttraction,      kSigEthicCalcPopAttraction,      sizeof(kSigEthicCalcPopAttraction),      false },
    { "S7M2c_ModNodeAddModifier",         rva::kModNodeAddModifier,          kSigModNodeAddModifier,          sizeof(kSigModNodeAddModifier),          false },
};

// ============================================================================
// Engine Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================
using GetUniqueBaseSpeciesFn = int32_t  (__fastcall*)(const void* country, int32_t max_out, void** out_buf, void* r9);
using FindPopGroupFn         = void*    (__fastcall*)(const void* colony, const void* key_req);
using EthicCalcAttractionFn  = int64_t* (__fastcall*)(const void* ethic, int64_t* out_fp, const void* pop_group, uint32_t planet_h);
using ModNodeAddModifierFn   = void     (__fastcall*)(void* node, const void* src, int64_t scale, uint32_t inc_mask);

using IsValidSubObjFn        = uint8_t  (__fastcall*)(const void* sub_obj);
using WeightModEvalFn        = void     (__fastcall*)(void* mod_block, int64_t* val_inout, void* event_scope);
using VirtualDeleteFn        = void     (__fastcall*)(void* obj, uint32_t flags);

using ModAddModifierFn       = void     (__fastcall*)(void* dst, const void* src, void* freelist, int64_t scale,
                                                      uint32_t inc_mask, uint32_t exc_mask, void* const* label_override);
using ModNodeMarkDirtyFn     = void     (__fastcall*)(void* node, uint32_t dirty_mask);
using ScopeVecDestroyFn      = void     (__fastcall*)(void* vec);
using ScopeExtraFreeFn       = void     (__fastcall*)(void* extra);
using CrtMallocFn            = void*    (__fastcall*)(size_t sz);
using ScriptProfCtorFn       = void*    (__fastcall*)(void* node, const void* ref_str, uint8_t flag_a, uint8_t flag_b);
using ScriptProfEndFn        = void     (__fastcall*)(void* unused_rcx, void* node);

// ============================================================================
// Module Runtime State & Atomic Telemetry
// ============================================================================
struct ModuleState {
    uintptr_t              exe_base               = 0;
    MtLogFn                log_fn                 = nullptr;
    bool                   enabled                = false;
    bool                   installed              = false;
    bool                   verify_mode            = false;
    bool                   opt_species            = true;
    bool                   opt_popgroup           = true;
    bool                   opt_ethic              = true;
    bool                   test_mode              = false;

    S7MTestEnv             test_env{};

    GetUniqueBaseSpeciesFn orig_get_unique_species = nullptr;
    FindPopGroupFn         orig_find_pop_group     = nullptr;
    EthicCalcAttractionFn  orig_ethic_calc_attr    = nullptr;
    ModNodeAddModifierFn   orig_mod_node_add       = nullptr;

    ModAddModifierFn       fn_mod_add_modifier     = nullptr;
    ModNodeMarkDirtyFn     fn_mod_node_mark_dirty  = nullptr;
    ScopeVecDestroyFn      fn_scope_vec_dtor       = nullptr;
    ScopeExtraFreeFn       fn_scope_extra_free     = nullptr;
    CrtMallocFn            fn_crt_malloc           = nullptr;
    ScriptProfCtorFn       fn_script_prof_ctor     = nullptr;
    ScriptProfEndFn        fn_script_prof_end      = nullptr;

    DWORD                  tls_idx                 = TLS_OUT_OF_INDEXES;
    bool                   fast_teb_tls            = false;
};

ModuleState g_st{};

struct AtomicStats {
    std::atomic<uint64_t> species_calls{0};
    std::atomic<uint64_t> species_cache_hits{0};
    std::atomic<uint64_t> species_fast_scans{0};
    std::atomic<uint64_t> species_fallbacks{0};

    std::atomic<uint64_t> popgroup_calls{0};
    std::atomic<uint64_t> popgroup_index_hits{0};
    std::atomic<uint64_t> popgroup_small_scans{0};
    std::atomic<uint64_t> popgroup_rebuilds{0};
    std::atomic<uint64_t> popgroup_misses{0};

    std::atomic<uint64_t> ethic_attr_calls{0};
    std::atomic<uint64_t> ethic_attr_zero_mod_hits{0};
    std::atomic<uint64_t> ethic_attr_scope_reuses{0};
    std::atomic<uint64_t> ethic_attr_prof_interns{0};

    std::atomic<uint64_t> modnode_add_calls{0};
    std::atomic<uint64_t> modnode_empty_skips{0};
    std::atomic<uint64_t> modnode_cat_noop_skips{0};
    std::atomic<uint64_t> modnode_mask_cache_hits{0};
    std::atomic<uint64_t> modnode_dense_def_hits{0};

    std::atomic<uint64_t> verify_checks{0};
    std::atomic<uint64_t> verify_mismatches{0};
};

AtomicStats g_stats{};

// Monotonic epoch bumped whenever CColony::FindPopGroup returns null_pg (miss),
// which precedes every CColony::CreatePopGroup (0x00ed7990) AND every in-place
// CPopGroup::m_Species mutation (0x007485d5). Also bumped on cache reset.
std::atomic<uint64_t> g_popgroup_miss_epoch{1};
std::atomic<uint32_t> g_cache_reset_epoch{1};

// ============================================================================
// Low-Level Pointer / Pool Helpers
// ============================================================================
inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

inline uint8_t* read_global_ptr(uint32_t global_rva, void* test_override) noexcept {
    if (g_st.test_mode) {
        return static_cast<uint8_t*>(test_override);
    }
    if (g_st.exe_base == 0) return nullptr;
    return *reinterpret_cast<uint8_t* const*>(g_st.exe_base + global_rva);
}

inline uint8_t read_script_profiler_flag() noexcept {
    if (g_st.test_mode) {
        return g_st.test_env.script_profiler_on;
    }
    if (g_st.exe_base == 0) return 0u;
    return *reinterpret_cast<const uint8_t*>(g_st.exe_base + rva::kScriptProfilerFlag);
}

// Exact Clausewitz CEntityPool lookup matching 0x007cba63..0x007cbaa0,
// 0x00504100..0x00504136, and 0x00ed7790..0x00ed77c0:
//   idx = handle & 0x00FFFFFF;
//   if (pool && idx < pool->cap) {
//       ent = *(uint8_t**)(pool->slots + idx * 16 + 8);
//       if (ent && *(uint32_t*)(ent + 0x10) == handle) return ent;
//   }
//   return null_ent;
inline uint8_t* resolve_pool_entity(const uint8_t* pool, uint8_t* null_ent, uint32_t handle) noexcept {
    if (pool != nullptr) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + rva::kPoolSlotsOff);
            if (slots != nullptr) {
                uint8_t* ent = *reinterpret_cast<uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (ent != nullptr &&
                    *reinterpret_cast<const uint32_t*>(ent + rva::kEntityHandleOff) == handle) {
                    return ent;
                }
            }
        }
    }
    return null_ent;
}

inline uint32_t get_pool_bound(const uint8_t* pool) noexcept {
    if (!pool) return 256u;
    const uint32_t cap    = *reinterpret_cast<const uint32_t*>(pool + rva::kPoolCapOff);
    const int32_t  max_id = *reinterpret_cast<const int32_t*>(pool + rva::kPoolMaxIdOff);
    const uint32_t max_u  = (max_id >= 0) ? (static_cast<uint32_t>(max_id) + 1u) : 0u;
    const uint32_t bound  = (cap >= max_u) ? (cap + 1u) : (max_u + 1u);
    return (bound > 256u) ? bound : 256u;
}

// Exact virtual validity call: sub = ent + 8; vt = *(void***)sub; return vt[1](sub) != 0;
inline bool call_entity_is_valid_plus8(const uint8_t* ent) noexcept {
    if (!ent) return false;
    const uint8_t* sub = ent + rva::kEntityVtableSubObjOff;
    void* const* vt = *reinterpret_cast<void* const* const*>(sub);
    if (!vt || !vt[1]) return false;
    return reinterpret_cast<IsValidSubObjFn>(vt[1])(sub) != 0u;
}

// Exact inline equivalent of CSpecies::GetBaseSpecies (0x005040f0)
inline uint8_t* get_base_species_exact(uint8_t* sp, const uint8_t* sp_pool, uint8_t* null_sp) noexcept {
    const uint32_t base_h = *reinterpret_cast<const uint32_t*>(sp + rva::kSpeciesBaseHandleOff);
    uint8_t* cand = resolve_pool_entity(sp_pool, null_sp, base_h);
    if (!call_entity_is_valid_plus8(cand)) {
        return sp;
    }
    const uint32_t base_h2 = *reinterpret_cast<const uint32_t*>(sp + rva::kSpeciesBaseHandleOff);
    return resolve_pool_entity(sp_pool, null_sp, base_h2);
}

// ============================================================================
// S7M1: CCountry::GetUniqueBaseSpecies (0x007cb990)
//   O(1) TLS Generation-Stamped Dedup + Validated out_buf==nullptr Fast-Cache
// ============================================================================
struct CachedSpeciesLink {
    uint32_t       sp_handle   = 0;
    const uint8_t* sp_ptr      = nullptr;
    uint32_t       base_handle = 0;
};

struct CountrySpeciesCacheSlot {
    const void*                    country       = nullptr;
    const uint32_t*                colonies_ptr  = nullptr;
    int32_t                        colonies_cnt  = -1;
    uint64_t                       shape_hash    = 0;
    uint64_t                       miss_epoch    = 0;
    uint32_t                       reset_epoch   = 0;
    int32_t                        unique_count  = 0;
    bool                           links_complete = false;
    uint16_t                       num_links     = 0;
    CachedSpeciesLink              links[64]{};
};

struct SpeciesTlsScratch {
    uint32_t                       cur_gen       = 0;
    uint32_t                       reset_epoch   = 0;
    std::vector<uint32_t>          seen_sp_gen;
    std::vector<uint32_t>          seen_sp_handle;
    std::vector<uint32_t>          seen_base_gen;
    std::vector<const uint8_t*>    seen_base_ptr;
    std::vector<const uint8_t*>    overflow_base_ptrs;

    static constexpr size_t        kCountryCacheCap = 64u; // power-of-2
    CountrySpeciesCacheSlot        country_cache[kCountryCacheCap]{};

    uint32_t next_gen(uint32_t sp_bound) {
        const uint32_t re = g_cache_reset_epoch.load(std::memory_order_relaxed);
        if (reset_epoch != re) {
            for (auto& s : country_cache) s.country = nullptr;
            reset_epoch = re;
        }
        // Cap generation array growth safely at 1M slots (4 MiB) while sizing
        // strictly by CEntityPool::capacity + 1 (Lesson #4).
        const size_t target_sz = static_cast<size_t>((sp_bound < (1u << 20)) ? sp_bound : (1u << 20));
        if (seen_sp_gen.size() < target_sz) {
            const size_t grow = std::max(target_sz, seen_sp_gen.size() * 2u);
            seen_sp_gen.resize(grow, 0u);
            seen_sp_handle.resize(grow, 0u);
            seen_base_gen.resize(grow, 0u);
            seen_base_ptr.resize(grow, nullptr);
        }
        ++cur_gen;
        if (cur_gen == 0u) {
            std::fill(seen_sp_gen.begin(), seen_sp_gen.end(), 0u);
            std::fill(seen_base_gen.begin(), seen_base_gen.end(), 0u);
            cur_gen = 1u;
        }
        overflow_base_ptrs.clear();
        return cur_gen;
    }
};

thread_local std::unique_ptr<SpeciesTlsScratch> tls_species_ptr;

inline SpeciesTlsScratch& get_tls_species() {
    SpeciesTlsScratch* p = tls_species_ptr.get();
    if (!p) {
        tls_species_ptr = std::make_unique<SpeciesTlsScratch>();
        p = tls_species_ptr.get();
    }
    return *p;
}

inline bool compute_country_colony_shape(
    const uint32_t* col_data,
    int32_t         col_cnt,
    const uint8_t*  planet_pool,
    uint8_t*        null_planet,
    uint64_t*       out_hash,
    int64_t*        out_total_pg) noexcept
{
    uint64_t h = mix64(reinterpret_cast<uintptr_t>(col_data) ^ (static_cast<uint64_t>(static_cast<uint32_t>(col_cnt)) << 32));
    int64_t total_pg = 0;
    for (int32_t i = 0; i < col_cnt; ++i) {
        const uint32_t col_h = col_data[i];
        const uint8_t* col = resolve_pool_entity(planet_pool, null_planet, col_h);
        if (!col) {
            h = mix64(h ^ static_cast<uint64_t>(col_h));
            continue;
        }
        const uint32_t* pg_data = *reinterpret_cast<const uint32_t* const*>(col + rva::kColonyPopGroupsDataOff);
        const int32_t   pg_cnt  = *reinterpret_cast<const int32_t*>(col + rva::kColonyPopGroupsCountOff);
        h ^= mix64(static_cast<uint64_t>(col_h) ^
                   (reinterpret_cast<uintptr_t>(pg_data) * 0x9E3779B97F4A7C15ULL) ^
                   static_cast<uint64_t>(static_cast<uint32_t>(pg_cnt)));
        if (pg_cnt > 0 && pg_data != nullptr) {
            total_pg += pg_cnt;
            const uint32_t h0 = pg_data[0];
            const uint32_t hm = pg_data[pg_cnt >> 1];
            const uint32_t h1 = pg_data[pg_cnt - 1];
            h = mix64(h ^ (static_cast<uint64_t>(h0) | (static_cast<uint64_t>(hm) << 21) | (static_cast<uint64_t>(h1) << 42)));
        }
    }
    *out_hash = h;
    *out_total_pg = total_pg;
    return true;
}

inline bool validate_cached_species_links(
    const CountrySpeciesCacheSlot& slot,
    const uint8_t*                 sp_pool,
    uint8_t*                       null_sp) noexcept
{
    if (!slot.links_complete) return false;
    for (uint16_t i = 0; i < slot.num_links; ++i) {
        const CachedSpeciesLink& lk = slot.links[i];
        const uint8_t* sp = resolve_pool_entity(sp_pool, null_sp, lk.sp_handle);
        if (sp != lk.sp_ptr) return false;
        if (*reinterpret_cast<const uint32_t*>(sp + rva::kSpeciesBaseHandleOff) != lk.base_handle) return false;
        if (!call_entity_is_valid_plus8(sp)) return false;
    }
    return true;
}

int32_t compute_unique_base_species_fast(
    const void* country_ptr,
    int32_t     max_out,
    void**      out_buf) noexcept
{
    if (!country_ptr) return 0;

    const auto* country = static_cast<const uint8_t*>(country_ptr);
    const uint32_t* col_data = *reinterpret_cast<const uint32_t* const*>(country + rva::kCountryColoniesDataOff);
    const int32_t   col_cnt  = *reinterpret_cast<const int32_t*>(country + rva::kCountryColoniesCountOff);
    if (col_cnt <= 0 || col_data == nullptr) {
        return 0;
    }

    const uint8_t* planet_pool = read_global_ptr(rva::kPlanetPoolPtr,   g_st.test_env.planet_pool_ptr);
    uint8_t*       null_planet = read_global_ptr(rva::kNullPlanetPtr,   g_st.test_env.null_planet_ptr);
    const uint8_t* pg_pool     = read_global_ptr(rva::kPopGroupPoolPtr, g_st.test_env.pop_group_pool_ptr);
    uint8_t*       null_pg     = read_global_ptr(rva::kNullPopGroupPtr, g_st.test_env.null_pop_group_ptr);
    const uint8_t* sp_pool     = read_global_ptr(rva::kSpeciesPoolPtr,  g_st.test_env.species_pool_ptr);
    uint8_t*       null_sp     = read_global_ptr(rva::kNullSpeciesPtr,  g_st.test_env.null_species_ptr);

    const bool count_only = (out_buf == nullptr || max_out <= 0);
    uint64_t shape_hash = 0;
    int64_t  total_pg   = 0;
    CountrySpeciesCacheSlot* cache_slot = nullptr;
    const uint64_t cur_miss_epoch  = g_popgroup_miss_epoch.load(std::memory_order_relaxed);
    const uint32_t cur_reset_epoch = g_cache_reset_epoch.load(std::memory_order_relaxed);

    // For count-only queries on empires with >64 pop groups (99.9% of calls from 0x007c9580),
    // validate the colony + popgroup shape fingerprint and cached CSpecies base-links.
    // For <=64 total pop groups, the O(1) generation-stamped pass takes <120 ns directly
    // and reads every [pg + 0x198] live.
    SpeciesTlsScratch& tls_species = get_tls_species();
    const bool allow_cross_call_cache = count_only && (g_st.test_mode || g_st.opt_popgroup);
    if (allow_cross_call_cache) {
        compute_country_colony_shape(col_data, col_cnt, planet_pool, null_planet, &shape_hash, &total_pg);
        if (total_pg > 64) {
            const size_t cidx = static_cast<size_t>(mix64(reinterpret_cast<uintptr_t>(country_ptr))) &
                                (SpeciesTlsScratch::kCountryCacheCap - 1u);
            cache_slot = &tls_species.country_cache[cidx];
            if (cache_slot->country == country_ptr &&
                cache_slot->colonies_ptr == col_data &&
                cache_slot->colonies_cnt == col_cnt &&
                cache_slot->shape_hash == shape_hash &&
                cache_slot->miss_epoch == cur_miss_epoch &&
                cache_slot->reset_epoch == cur_reset_epoch &&
                validate_cached_species_links(*cache_slot, sp_pool, null_sp))
            {
                g_stats.species_cache_hits.fetch_add(1, std::memory_order_relaxed);
                return cache_slot->unique_count;
            }
        }
    }

    g_stats.species_fast_scans.fetch_add(1, std::memory_order_relaxed);

    const uint32_t sp_bound = get_pool_bound(sp_pool);
    const uint32_t gen      = tls_species.next_gen(sp_bound);
    const size_t   tbl_sz   = tls_species.seen_sp_gen.size();

    uint32_t*       seen_sp_gen    = tls_species.seen_sp_gen.data();
    uint32_t*       seen_sp_h      = tls_species.seen_sp_handle.data();
    uint32_t*       seen_base_gen  = tls_species.seen_base_gen.data();
    const uint8_t** seen_base_ptr  = tls_species.seen_base_ptr.data();

    int32_t  unique_count   = 0;
    uint16_t recorded_links = 0;
    bool     links_ok       = true;
    CachedSpeciesLink temp_links[64];

    for (int32_t ci = 0; ci < col_cnt; ++ci) {
        const uint32_t col_h = col_data[ci];
        const uint8_t* col = resolve_pool_entity(planet_pool, null_planet, col_h);
        if (!col) continue;

        const uint32_t* pg_data = *reinterpret_cast<const uint32_t* const*>(col + rva::kColonyPopGroupsDataOff);
        const int32_t   pg_cnt  = *reinterpret_cast<const int32_t*>(col + rva::kColonyPopGroupsCountOff);
        if (pg_cnt <= 0 || pg_data == nullptr) continue;

        for (int32_t pi = 0; pi < pg_cnt; ++pi) {
            const uint32_t pg_h = pg_data[pi];
            const uint8_t* pg = resolve_pool_entity(pg_pool, null_pg, pg_h);
            if (!pg) continue;

            const uint32_t sp_h   = *reinterpret_cast<const uint32_t*>(pg + rva::kPopGroupSpeciesHandleOff);
            const uint32_t sp_idx = sp_h & 0x00FFFFFFu;

            // Fast O(1) exact-handle skip: if this exact species_handle was already
            // evaluated during this call, its base_species is already recorded (or sp was invalid).
            if (sp_idx < tbl_sz && seen_sp_gen[sp_idx] == gen && seen_sp_h[sp_idx] == sp_h) {
                continue;
            }

            uint8_t* sp = resolve_pool_entity(sp_pool, null_sp, sp_h);
            if (sp_idx < tbl_sz && sp != null_sp &&
                *reinterpret_cast<const uint32_t*>(sp + rva::kEntityHandleOff) == sp_h)
            {
                seen_sp_gen[sp_idx] = gen;
                seen_sp_h[sp_idx]   = sp_h;
            }

            if (!call_entity_is_valid_plus8(sp)) {
                continue;
            }

            if (cache_slot != nullptr) {
                if (recorded_links < 64u) {
                    temp_links[recorded_links].sp_handle   = sp_h;
                    temp_links[recorded_links].sp_ptr      = sp;
                    temp_links[recorded_links].base_handle = *reinterpret_cast<const uint32_t*>(sp + rva::kSpeciesBaseHandleOff);
                    ++recorded_links;
                } else {
                    links_ok = false;
                }
            }

            uint8_t* base_sp = get_base_species_exact(sp, sp_pool, null_sp);
            if (!base_sp) continue;

            const uint32_t base_idx = (*reinterpret_cast<const uint32_t*>(base_sp + rva::kEntityHandleOff)) & 0x00FFFFFFu;
            bool already_seen = false;
            if (base_idx < tbl_sz) {
                if (seen_base_gen[base_idx] != gen) {
                    seen_base_gen[base_idx] = gen;
                    seen_base_ptr[base_idx] = base_sp;
                } else if (seen_base_ptr[base_idx] == base_sp) {
                    already_seen = true;
                } else {
                    auto& ov = tls_species.overflow_base_ptrs;
                    if (std::find(ov.begin(), ov.end(), base_sp) != ov.end()) {
                        already_seen = true;
                    } else {
                        ov.push_back(base_sp);
                    }
                }
            } else {
                auto& ov = tls_species.overflow_base_ptrs;
                if (std::find(ov.begin(), ov.end(), base_sp) != ov.end()) {
                    already_seen = true;
                } else {
                    ov.push_back(base_sp);
                }
            }

            if (already_seen) {
                continue;
            }

            // CRITICAL PARITY INVARIANT (0x007cbd22: mov [r14 + r13*8], rdi):
            // Deduplication is keyed by `base_sp`, while `out_buf[unique_idx]` receives
            // `sp` (`rdi`, the first-encountered CSpecies* belonging to `base_sp`).
            const int32_t unique_idx = unique_count++;
            if (!count_only && unique_idx < max_out) {
                out_buf[unique_idx] = sp;
            }
        }
    }

    if (cache_slot != nullptr) {
        cache_slot->country        = country_ptr;
        cache_slot->colonies_ptr   = col_data;
        cache_slot->colonies_cnt   = col_cnt;
        cache_slot->shape_hash     = shape_hash;
        cache_slot->miss_epoch     = cur_miss_epoch;
        cache_slot->reset_epoch    = cur_reset_epoch;
        cache_slot->unique_count   = unique_count;
        cache_slot->links_complete = links_ok;
        cache_slot->num_links      = recorded_links;
        if (links_ok && recorded_links > 0u) {
            std::memcpy(cache_slot->links, temp_links, static_cast<size_t>(recorded_links) * sizeof(CachedSpeciesLink));
        }
    }

    return unique_count;
}

int32_t __fastcall hk_country_get_unique_base_species(
    const void* country,
    int32_t     max_out,
    void**      out_buf,
    void*       r9)
{
    g_stats.species_calls.fetch_add(1, std::memory_order_relaxed);

    const int32_t fast_cnt = compute_unique_base_species_fast(country, max_out, out_buf);

    const bool do_verify = g_st.test_mode ? g_st.test_env.verify_mode : g_st.verify_mode;
    GetUniqueBaseSpeciesFn orig_fn = g_st.test_mode ? g_st.test_env.orig_get_unique_species : g_st.orig_get_unique_species;
    if (do_verify && orig_fn != nullptr) {
        g_stats.verify_checks.fetch_add(1, std::memory_order_relaxed);
        const bool has_buf = (out_buf != nullptr && max_out > 0);
        std::vector<void*> ref_buf;
        if (has_buf) {
            ref_buf.resize(static_cast<size_t>(max_out), nullptr);
        }
        const int32_t ref_cnt = orig_fn(country, max_out, has_buf ? ref_buf.data() : nullptr, r9);
        bool mismatch = (fast_cnt != ref_cnt);
        if (!mismatch && has_buf) {
            const int32_t n_written = (ref_cnt < max_out) ? ref_cnt : max_out;
            for (int32_t i = 0; i < n_written; ++i) {
                if (out_buf[i] != ref_buf[static_cast<size_t>(i)]) {
                    mismatch = true;
                    break;
                }
            }
        }
        if (mismatch) {
            g_stats.verify_mismatches.fetch_add(1, std::memory_order_relaxed);
            if (g_st.log_fn) {
                g_st.log_fn("[stellaris_mt][S7M1][VERIFY-FAIL] GetUniqueBaseSpecies mismatch: fast=%d ref=%d country=%p",
                            fast_cnt, ref_cnt, country);
            }
            if (has_buf) {
                const int32_t n_copy = (ref_cnt < max_out) ? ref_cnt : max_out;
                if (n_copy > 0) {
                    std::memcpy(out_buf, ref_buf.data(), static_cast<size_t>(n_copy) * sizeof(void*));
                }
            }
            return ref_cnt;
        }
    }

    return fast_cnt;
}

// ============================================================================
// S7M2a: CColony::FindPopGroup (0x00ed7760)
//   Per-Colony 8-Byte Open-Addressing Flat Side-Index with Self-Healing Hits
// ============================================================================
struct PopGroupBucket {
    uint32_t species_h  = 0;
    uint16_t cat_lo16   = 0;
    uint16_t slot_plus1 = 0; // 0 = empty bucket, else 1-based index into colony->pop_groups
};
static_assert(sizeof(PopGroupBucket) == 8, "PopGroupBucket must stay 8 bytes (8 buckets per 64B cache line)");

inline uint16_t compute_cat_tag16(uint64_t cat_key) noexcept {
    const uint64_t mixed = (cat_key >> 3) ^ (cat_key >> 19) ^ (cat_key >> 35);
    return static_cast<uint16_t>(mixed & 0xFFFFu);
}

inline uint64_t hash_popgroup_key(uint32_t species_h, uint64_t cat_key) noexcept {
    return mix64(static_cast<uint64_t>(species_h) ^ (cat_key * 0x9E3779B97F4A7C15ULL));
}

struct ColonyFlatIndex {
    const void*                 colony         = nullptr;
    const uint32_t*             pg_data        = nullptr;
    int32_t                     pg_count       = -1;
    uint32_t                    first_h        = 0;
    uint32_t                    mid_h          = 0;
    uint32_t                    last_h         = 0;
    uint32_t                    mask           = 63u;
    bool                        had_duplicates = false;
    PopGroupBucket              inline_buckets[64]{}; // covers up to 32 pop groups inline with 0 heap allocs
    std::vector<PopGroupBucket> large_buckets;        // used only when colony has > 32 pop groups

    PopGroupBucket* buckets_ptr() noexcept {
        return large_buckets.empty() ? inline_buckets : large_buckets.data();
    }
    const PopGroupBucket* buckets_ptr() const noexcept {
        return large_buckets.empty() ? inline_buckets : large_buckets.data();
    }
};

struct ColonySideIndexTls {
    static constexpr size_t kTableCap = 256u; // power-of-2 per-thread colony table
    uint32_t                reset_epoch = 0;
    ColonyFlatIndex*        mru         = nullptr;
    ColonyFlatIndex         slots[kTableCap]{};

    ColonyFlatIndex* get_slot(const void* colony) noexcept {
        const uint32_t re = g_cache_reset_epoch.load(std::memory_order_relaxed);
        if (reset_epoch != re) {
            mru = nullptr;
            for (auto& s : slots) {
                s.colony = nullptr;
                s.pg_count = -1;
            }
            reset_epoch = re;
        }
        if (mru && mru->colony == colony) {
            return mru;
        }
        const size_t base = static_cast<size_t>(mix64(reinterpret_cast<uintptr_t>(colony)));
        // 4-way associative probe window so hot sets of colonies do not evict each other
        ColonyFlatIndex* empty_cand = nullptr;
        for (size_t probe = 0; probe < 4u; ++probe) {
            ColonyFlatIndex* cand = &slots[(base + probe) & (kTableCap - 1u)];
            if (cand->colony == colony) {
                mru = cand;
                return cand;
            }
            if (!empty_cand && cand->colony == nullptr) {
                empty_cand = cand;
            }
        }
        ColonyFlatIndex* victim = empty_cand ? empty_cand : &slots[base & (kTableCap - 1u)];
        mru = victim;
        return victim;
    }
};

thread_local std::unique_ptr<ColonySideIndexTls> tls_colony_idx_ptr;

inline ColonySideIndexTls& get_tls_colony_idx() {
    ColonySideIndexTls* p = tls_colony_idx_ptr.get();
    if (!p) {
        tls_colony_idx_ptr = std::make_unique<ColonySideIndexTls>();
        p = tls_colony_idx_ptr.get();
    }
    return *p;
}

// Exact Vanilla linear scan (used for tiny colonies <= 4, >65534 overflow, and null_pg edge case)
uint8_t* linear_find_pop_group_exact(
    const uint32_t* pg_handles,
    int32_t         pg_count,
    const uint8_t*  pg_pool,
    uint8_t*        null_pg,
    uint32_t        req_species_h,
    uint64_t        req_cat_key) noexcept
{
    for (int32_t i = 0; i < pg_count; ++i) {
        uint8_t* pg = resolve_pool_entity(pg_pool, null_pg, pg_handles[i]);
        if (!pg) continue;
        if (*reinterpret_cast<const uint32_t*>(pg + rva::kPopGroupSpeciesHandleOff) == req_species_h &&
            *reinterpret_cast<const uint64_t*>(pg + rva::kPopGroupCategoryKeyOff) == req_cat_key)
        {
            return pg;
        }
    }
    g_popgroup_miss_epoch.fetch_add(1, std::memory_order_relaxed);
    g_stats.popgroup_misses.fetch_add(1, std::memory_order_relaxed);
    return null_pg;
}

// Single-pass self-healing rebuild of ColonyFlatIndex + exact first-match return
uint8_t* rebuild_colony_index_and_find(
    ColonyFlatIndex* idx,
    const void*      colony,
    const uint32_t*  pg_handles,
    int32_t          pg_count,
    const uint8_t*   pg_pool,
    uint8_t*         null_pg,
    uint32_t         req_species_h,
    uint64_t         req_cat_key) noexcept
{
    g_stats.popgroup_rebuilds.fetch_add(1, std::memory_order_relaxed);

    uint32_t cap = 64u;
    const uint32_t need = static_cast<uint32_t>(pg_count) * 2u;
    while (cap < need) {
        cap <<= 1u;
    }

    PopGroupBucket* buckets = nullptr;
    if (cap <= 64u) {
        if (!idx->large_buckets.empty()) {
            idx->large_buckets.clear();
        }
        std::memset(idx->inline_buckets, 0, sizeof(idx->inline_buckets));
        buckets = idx->inline_buckets;
    } else {
        idx->large_buckets.assign(cap, PopGroupBucket{});
        buckets = idx->large_buckets.data();
    }

    const uint32_t mask = cap - 1u;
    idx->colony         = colony;
    idx->pg_data        = pg_handles;
    idx->pg_count       = pg_count;
    idx->first_h        = pg_handles[0];
    idx->mid_h          = pg_handles[pg_count >> 1];
    idx->last_h         = pg_handles[pg_count - 1];
    idx->mask           = mask;
    idx->had_duplicates = false;

    uint8_t* first_match = nullptr;

    for (int32_t slot = 0; slot < pg_count; ++slot) {
        const uint32_t pg_h = pg_handles[slot];
        uint8_t* pg = resolve_pool_entity(pg_pool, null_pg, pg_h);
        if (!pg) continue;

        const uint32_t sp_h    = *reinterpret_cast<const uint32_t*>(pg + rva::kPopGroupSpeciesHandleOff);
        const uint64_t cat_key = *reinterpret_cast<const uint64_t*>(pg + rva::kPopGroupCategoryKeyOff);

        if (!first_match && sp_h == req_species_h && cat_key == req_cat_key) {
            first_match = pg;
        }

        if (pg == null_pg) continue;

        const uint16_t tag16 = compute_cat_tag16(cat_key);
        const uint64_t h     = hash_popgroup_key(sp_h, cat_key);
        for (uint32_t step = 0; step <= mask; ++step) {
            PopGroupBucket& b = buckets[(static_cast<uint32_t>(h) + step) & mask];
            if (b.slot_plus1 == 0u) {
                b.species_h  = sp_h;
                b.cat_lo16   = tag16;
                b.slot_plus1 = static_cast<uint16_t>(slot + 1);
                break;
            }
            if (b.species_h == sp_h && b.cat_lo16 == tag16) {
                const uint32_t prev_slot = static_cast<uint32_t>(b.slot_plus1) - 1u;
                uint8_t* prev_pg = resolve_pool_entity(pg_pool, null_pg, pg_handles[prev_slot]);
                if (prev_pg != null_pg &&
                    *reinterpret_cast<const uint64_t*>(prev_pg + rva::kPopGroupCategoryKeyOff) == cat_key)
                {
                    // Duplicate (species_h, cat_key) on the same colony: keep the earliest slot!
                    idx->had_duplicates = true;
                    break;
                }
            }
        }
    }

    if (first_match) {
        return first_match;
    }

    g_popgroup_miss_epoch.fetch_add(1, std::memory_order_relaxed);
    g_stats.popgroup_misses.fetch_add(1, std::memory_order_relaxed);
    return null_pg;
}

void* find_pop_group_fast(const void* colony_ptr, const void* key_req_ptr) noexcept {
    const uint8_t* pg_pool = read_global_ptr(rva::kPopGroupPoolPtr, g_st.test_env.pop_group_pool_ptr);
    uint8_t*       null_pg = read_global_ptr(rva::kNullPopGroupPtr, g_st.test_env.null_pop_group_ptr);

    if (!colony_ptr || !key_req_ptr) return null_pg;

    const auto* colony  = static_cast<const uint8_t*>(colony_ptr);
    const auto* key_req = static_cast<const uint8_t*>(key_req_ptr);

    const uint32_t* pg_handles = *reinterpret_cast<const uint32_t* const*>(colony + rva::kColonyPopGroupsDataOff);
    const int32_t   pg_count   = *reinterpret_cast<const int32_t*>(colony + rva::kColonyPopGroupsCountOff);
    if (pg_count <= 0 || pg_handles == nullptr) {
        return null_pg;
    }

    const uint32_t req_species_h = *reinterpret_cast<const uint32_t*>(key_req + rva::kPopGroupReqSpeciesOff);
    const uint64_t req_cat_key   = *reinterpret_cast<const uint64_t*>(key_req + rva::kPopGroupReqCategoryOff);

    // Guard the degenerate case where the caller explicitly asks for null_pg's dummy fields.
    if (null_pg != nullptr &&
        *reinterpret_cast<const uint32_t*>(null_pg + rva::kPopGroupSpeciesHandleOff) == req_species_h &&
        *reinterpret_cast<const uint64_t*>(null_pg + rva::kPopGroupCategoryKeyOff) == req_cat_key)
    {
        return linear_find_pop_group_exact(pg_handles, pg_count, pg_pool, null_pg, req_species_h, req_cat_key);
    }

    // Small colonies (<= 4 pop groups) or >65534 overflow: direct unrolled scan.
    if (pg_count <= 4 || pg_count > 65534) {
        g_stats.popgroup_small_scans.fetch_add(1, std::memory_order_relaxed);
        return linear_find_pop_group_exact(pg_handles, pg_count, pg_pool, null_pg, req_species_h, req_cat_key);
    }

    ColonyFlatIndex* idx = get_tls_colony_idx().get_slot(colony_ptr);
    if (idx->colony != colony_ptr ||
        idx->pg_data != pg_handles ||
        idx->pg_count != pg_count ||
        idx->first_h != pg_handles[0] ||
        idx->mid_h != pg_handles[pg_count >> 1] ||
        idx->last_h != pg_handles[pg_count - 1])
    {
        return rebuild_colony_index_and_find(
            idx, colony_ptr, pg_handles, pg_count, pg_pool, null_pg, req_species_h, req_cat_key);
    }

    const PopGroupBucket* buckets = idx->buckets_ptr();
    const uint32_t mask  = idx->mask;
    const uint16_t tag16 = compute_cat_tag16(req_cat_key);
    const uint64_t h     = hash_popgroup_key(req_species_h, req_cat_key);

    for (uint32_t step = 0; step <= mask; ++step) {
        const PopGroupBucket b = buckets[(static_cast<uint32_t>(h) + step) & mask];
        if (b.slot_plus1 == 0u) {
            // Miss in flat table: self-heal rebuild + scan guarantees 0% risk of
            // missing a freshly mutated in-place [pg + 0x198]/[pg + 0x1a0] key.
            return rebuild_colony_index_and_find(
                idx, colony_ptr, pg_handles, pg_count, pg_pool, null_pg, req_species_h, req_cat_key);
        }

        if (b.species_h == req_species_h && b.cat_lo16 == tag16) {
            const uint32_t slot = static_cast<uint32_t>(b.slot_plus1) - 1u;
            if (slot >= static_cast<uint32_t>(pg_count)) {
                return rebuild_colony_index_and_find(
                    idx, colony_ptr, pg_handles, pg_count, pg_pool, null_pg, req_species_h, req_cat_key);
            }

            uint8_t* pg = resolve_pool_entity(pg_pool, null_pg, pg_handles[slot]);
            if (pg == null_pg) {
                return rebuild_colony_index_and_find(
                    idx, colony_ptr, pg_handles, pg_count, pg_pool, null_pg, req_species_h, req_cat_key);
            }

            const uint32_t cur_sp  = *reinterpret_cast<const uint32_t*>(pg + rva::kPopGroupSpeciesHandleOff);
            const uint64_t cur_cat = *reinterpret_cast<const uint64_t*>(pg + rva::kPopGroupCategoryKeyOff);
            if (cur_sp == req_species_h && cur_cat == req_cat_key) {
                if (idx->had_duplicates && slot > 0u) {
                    // Verify no earlier slot < slot acquired this key
                    for (uint32_t prev = 0; prev < slot; ++prev) {
                        uint8_t* p2 = resolve_pool_entity(pg_pool, null_pg, pg_handles[prev]);
                        if (p2 &&
                            *reinterpret_cast<const uint32_t*>(p2 + rva::kPopGroupSpeciesHandleOff) == req_species_h &&
                            *reinterpret_cast<const uint64_t*>(p2 + rva::kPopGroupCategoryKeyOff) == req_cat_key)
                        {
                            return rebuild_colony_index_and_find(
                                idx, colony_ptr, pg_handles, pg_count, pg_pool, null_pg, req_species_h, req_cat_key);
                        }
                    }
                }
                g_stats.popgroup_index_hits.fetch_add(1, std::memory_order_relaxed);
                return pg;
            }

            // If `slot` no longer matches even the bucket's species or 16-bit tag, `slot`
            // was mutated in-place (0x007485d5): self-heal rebuild immediately.
            if (cur_sp != req_species_h || compute_cat_tag16(cur_cat) != tag16) {
                return rebuild_colony_index_and_find(
                    idx, colony_ptr, pg_handles, pg_count, pg_pool, null_pg, req_species_h, req_cat_key);
            }
            // Otherwise: rare 1-in-65536 16-bit tag collision between two valid categories of the same species; keep probing.
        }
    }

    return rebuild_colony_index_and_find(
        idx, colony_ptr, pg_handles, pg_count, pg_pool, null_pg, req_species_h, req_cat_key);
}

void* __fastcall hk_colony_find_pop_group(const void* colony, const void* key_req) {
    g_stats.popgroup_calls.fetch_add(1, std::memory_order_relaxed);

    void* fast_pg = find_pop_group_fast(colony, key_req);

    const bool do_verify = g_st.test_mode ? g_st.test_env.verify_mode : g_st.verify_mode;
    FindPopGroupFn orig_fn = g_st.test_mode ? g_st.test_env.orig_find_pop_group : g_st.orig_find_pop_group;
    if (do_verify && orig_fn != nullptr) {
        g_stats.verify_checks.fetch_add(1, std::memory_order_relaxed);
        void* ref_pg = orig_fn(colony, key_req);
        if (fast_pg != ref_pg) {
            g_stats.verify_mismatches.fetch_add(1, std::memory_order_relaxed);
            if (g_st.log_fn) {
                g_st.log_fn("[stellaris_mt][S7M2a][VERIFY-FAIL] FindPopGroup mismatch: fast=%p ref=%p colony=%p",
                            fast_pg, ref_pg, colony);
            }
            return ref_pg;
        }
    }

    return fast_pg;
}

// ============================================================================
// S7M2b: CEthic::CalcPopAttraction (0x00492290)
//   Reusable TLS POD CEventScope Pair + Persistent SSO-Free Profiler Interner
// ============================================================================
// Clausewitz ref-counted string wrapper passed to 0x01d00c00:
//   +0x00: uint32_t refcount (set to 2 so nobody frees it)
//   +0x04..+0x0f: zero padding
//   +0x10..+0x1f: inline 16B SSO chars (if cap < 16) or const char* heap/static ptr (if cap >= 16)
//   +0x20: uint64_t size
//   +0x28: uint64_t cap
struct ClausewitzRefStringRaw {
    uint32_t refcount = 2u;
    uint32_t pad[3]   = {};
    union {
        char        sso_buf[16];
        const char* ptr;
    } data{};
    uint64_t size = 0;
    uint64_t cap  = 15u;
};
static_assert(sizeof(ClausewitzRefStringRaw) == 0x30, "ClausewitzRefStringRaw layout must match 0x004922f8..0x004923a6");

struct InternedEthicProfStr {
    const void*            ethic_ptr = nullptr;
    const char*            key_ptr   = nullptr;
    size_t                 key_len   = 0;
    std::string            formatted;
    ClausewitzRefStringRaw ref_str{};
};

class EthicProfStringCache {
public:
    EthicProfStringCache() noexcept { InitializeSRWLock(&lock_); }

    const ClausewitzRefStringRaw* get_or_intern(const uint8_t* ethic) noexcept {
        const uint8_t* str_obj = ethic + rva::kEthicKeyStrOff;
        const size_t   key_len = *reinterpret_cast<const size_t*>(str_obj + 0x10u);
        const size_t   key_cap = *reinterpret_cast<const size_t*>(str_obj + 0x18u);
        const char*    key_ptr = (key_cap >= 16u)
            ? *reinterpret_cast<const char* const*>(str_obj)
            : reinterpret_cast<const char*>(str_obj);

        AcquireSRWLockShared(&lock_);
        for (const auto& up : entries_) {
            if (up->ethic_ptr == ethic && up->key_ptr == key_ptr && up->key_len == key_len) {
                const ClausewitzRefStringRaw* ret = &up->ref_str;
                ReleaseSRWLockShared(&lock_);
                return ret;
            }
        }
        ReleaseSRWLockShared(&lock_);

        AcquireSRWLockExclusive(&lock_);
        for (const auto& up : entries_) {
            if (up->ethic_ptr == ethic && up->key_ptr == key_ptr && up->key_len == key_len) {
                const ClausewitzRefStringRaw* ret = &up->ref_str;
                ReleaseSRWLockExclusive(&lock_);
                return ret;
            }
        }

        auto item = std::make_unique<InternedEthicProfStr>();
        item->ethic_ptr = ethic;
        item->key_ptr   = key_ptr;
        item->key_len   = key_len;

        char stack_fmt[256];
        const size_t total_len = format_ethic_pop_attraction_key(key_ptr, key_len, stack_fmt, sizeof(stack_fmt));
        if (total_len < sizeof(stack_fmt)) {
            item->formatted.assign(stack_fmt, total_len);
        } else {
            item->formatted.reserve(6u + key_len + 15u);
            item->formatted.append("ethic.", 6u);
            if (key_ptr && key_len > 0u) item->formatted.append(key_ptr, key_len);
            item->formatted.append(".pop_attraction", 15u);
        }

        std::memset(&item->ref_str, 0, sizeof(item->ref_str));
        item->ref_str.refcount = 2u;
        item->ref_str.size     = item->formatted.size();
        if (item->formatted.size() < 16u) {
            std::memcpy(item->ref_str.data.sso_buf, item->formatted.c_str(), item->formatted.size() + 1u);
            item->ref_str.cap = 15u;
        } else {
            item->ref_str.data.ptr = item->formatted.c_str();
            item->ref_str.cap      = item->formatted.size();
        }

        const ClausewitzRefStringRaw* ret = &item->ref_str;
        entries_.push_back(std::move(item));
        g_stats.ethic_attr_prof_interns.fetch_add(1, std::memory_order_relaxed);
        ReleaseSRWLockExclusive(&lock_);
        return ret;
    }

    void reset() noexcept {
        AcquireSRWLockExclusive(&lock_);
        entries_.clear();
        ReleaseSRWLockExclusive(&lock_);
    }

private:
    SRWLOCK                                        lock_;
    std::vector<std::unique_ptr<InternedEthicProfStr>> entries_;
};

EthicProfStringCache g_ethic_prof_cache;

#pragma warning(push)
#pragma warning(disable: 4324) // structure padded due to alignment specifier
// Trivially-destructible POD TLS scope pair (0 destructor registration, safe across ExitProcess).
struct alignas(16) EthicTlsScopePair {
    uint8_t   s_planet[0x180];
    uint8_t   s_pop[0x180];
    uintptr_t init_exe_base;
    bool      in_use;
};
#pragma warning(pop)

thread_local EthicTlsScopePair tls_ethic_scopes{};

// Exact bit-identical initialization matching 0x00429770 + 0x0042cf70(seed=0)
inline void init_raw_event_scope(uint8_t* s, uintptr_t exe_base) noexcept {
    std::memset(s, 0, 0x170u);
    *reinterpret_cast<uintptr_t*>(s + 0x00u) = exe_base + rva::kScopeVtable;
    *reinterpret_cast<uint32_t*>(s + 0x24u)  = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(s + 0x30u)     = s;
    *reinterpret_cast<void**>(s + 0x38u)     = s;
    *reinterpret_cast<void**>(s + 0x40u)     = s;
    *reinterpret_cast<uint32_t*>(s + 0x68u)  = 0xede419c6u; // exact 0x0042cf70(seed=0) output
    *reinterpret_cast<uintptr_t*>(s + 0x70u) = exe_base + rva::kScopeVecVtable;
    *reinterpret_cast<void**>(s + 0x78u)     = s + 0x88u;
    *reinterpret_cast<uint64_t*>(s + 0x80u)  = 4ULL;        // cap=4, size=0
}

inline bool scope_needs_dynamic_cleanup(const uint8_t* s) noexcept {
    return (*reinterpret_cast<void* const*>(s + 0x48u) != nullptr) ||
           (*reinterpret_cast<void* const*>(s + 0x50u) != nullptr) ||
           (*reinterpret_cast<void* const*>(s + 0x58u) != nullptr) ||
           (*reinterpret_cast<void* const*>(s + 0x60u) != nullptr) ||
           (*reinterpret_cast<void* const*>(s + 0x78u) != (s + 0x88u)) ||
           (*reinterpret_cast<const uint32_t*>(s + 0x84u) != 0u);
}

inline void reset_dirty_scope_to_clean_pod(uint8_t* s, uintptr_t exe_base) noexcept {
    ScopeVecDestroyFn vec_dtor   = g_st.test_mode ? g_st.test_env.fn_scope_vec_dtor : g_st.fn_scope_vec_dtor;
    ScopeExtraFreeFn  extra_free = g_st.test_mode ? g_st.test_env.fn_scope_extra_free : g_st.fn_scope_extra_free;
    if (vec_dtor) {
        vec_dtor(s + 0x70u);
    }
    for (size_t off : { size_t{0x60u}, size_t{0x58u}, size_t{0x50u} }) {
        void* p = *reinterpret_cast<void**>(s + off);
        if (p) {
            void** vt = *reinterpret_cast<void***>(p);
            if (vt && vt[0]) {
                reinterpret_cast<VirtualDeleteFn>(vt[0])(p, 1u);
            }
        }
    }
    void* extra = *reinterpret_cast<void**>(s + 0x48u);
    if (extra && extra_free) {
        extra_free(extra);
    }
    init_raw_event_scope(s, exe_base);
}

int64_t eval_ethic_pop_attraction_fast(
    const uint8_t* ethic,
    const void*    pop_group,
    uint32_t       planet_h,
    bool           allow_script_prof) noexcept
{
    const int32_t mod_cnt  = *reinterpret_cast<const int32_t*>(ethic + rva::kEthicAttractionModsCountOff);
    const int64_t base_val = *reinterpret_cast<const int64_t*>(ethic + rva::kEthicBaseAttractionOff);
    if (mod_cnt <= 0) {
        g_stats.ethic_attr_zero_mod_hits.fetch_add(1, std::memory_order_relaxed);
        return (base_val > 0) ? base_val : 0;
    }

    // Re-entrancy guard: if a nested trigger somehow calls CalcPopAttraction recursively,
    // use a temporary stack pair so outer TLS scopes are never clobbered.
    EthicTlsScopePair stack_fallback;
    uint8_t* s_planet = nullptr;
    uint8_t* s_pop    = nullptr;
    bool using_tls    = false;

    if (!tls_ethic_scopes.in_use) {
        tls_ethic_scopes.in_use = true;
        using_tls = true;
        if (tls_ethic_scopes.init_exe_base != g_st.exe_base) {
            init_raw_event_scope(tls_ethic_scopes.s_planet, g_st.exe_base);
            init_raw_event_scope(tls_ethic_scopes.s_pop,    g_st.exe_base);
            tls_ethic_scopes.init_exe_base = g_st.exe_base;
        }
        s_planet = tls_ethic_scopes.s_planet;
        s_pop    = tls_ethic_scopes.s_pop;
    } else {
        init_raw_event_scope(stack_fallback.s_planet, g_st.exe_base);
        init_raw_event_scope(stack_fallback.s_pop,    g_st.exe_base);
        s_planet = stack_fallback.s_planet;
        s_pop    = stack_fallback.s_pop;
    }

    void* prof_node = nullptr;
    CrtMallocFn      malloc_fn = g_st.test_mode ? g_st.test_env.fn_crt_malloc : g_st.fn_crt_malloc;
    ScriptProfCtorFn prof_ctor = g_st.test_mode ? g_st.test_env.fn_script_prof_ctor : g_st.fn_script_prof_ctor;
    ScriptProfEndFn  prof_end  = g_st.test_mode ? g_st.test_env.fn_script_prof_end : g_st.fn_script_prof_end;
    if (allow_script_prof && read_script_profiler_flag() != 0u &&
        malloc_fn && prof_ctor && prof_end)
    {
        const ClausewitzRefStringRaw* ref_str = g_ethic_prof_cache.get_or_intern(ethic);
        void* raw = malloc_fn(0x48u);
        if (raw) {
            prof_node = prof_ctor(raw, ref_str, 1u, 0u);
        }
    }

    // Patch planet_scope (0x004923fa..0x00492418)
    *reinterpret_cast<uint64_t*>(s_planet + 0x08u) = 0x0000010000000000ULL;
    *reinterpret_cast<uint32_t*>(s_planet + 0x10u) = planet_h;
    *reinterpret_cast<uint64_t*>(s_planet + 0x14u) = 0ULL;
    *reinterpret_cast<uint64_t*>(s_planet + 0x1cu) = 0ULL;
    *reinterpret_cast<uint32_t*>(s_planet + 0x24u) = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(s_planet + 0x30u)    = s_planet;
    *reinterpret_cast<void**>(s_planet + 0x38u)    = s_planet;
    *reinterpret_cast<void**>(s_planet + 0x40u)    = s_planet;

    // Patch pop_group_scope (0x00492429..0x0049244a)
    *reinterpret_cast<uint64_t*>(s_pop + 0x08u)   = 0x20ULL;
    *reinterpret_cast<uint32_t*>(s_pop + 0x10u)   = 0u;
    *reinterpret_cast<uint64_t*>(s_pop + 0x14u)   = 0ULL;
    *reinterpret_cast<const void**>(s_pop + 0x1cu)= pop_group;
    *reinterpret_cast<uint32_t*>(s_pop + 0x24u)   = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(s_pop + 0x30u)      = s_pop;
    *reinterpret_cast<void**>(s_pop + 0x38u)      = s_planet;
    *reinterpret_cast<void**>(s_pop + 0x40u)      = s_pop;

    int64_t val = base_val;
    void* const* mods = *reinterpret_cast<void* const* const*>(ethic + rva::kEthicAttractionModsDataOff);
    if (mods != nullptr) {
        for (int32_t i = 0; i < mod_cnt; ++i) {
            void* mb = mods[i];
            if (!mb) continue;
            void** vt = *reinterpret_cast<void***>(mb);
            reinterpret_cast<WeightModEvalFn>(vt[4])(mb, &val, s_pop);
        }
    }

    // Keep TLS buffers 100% POD / zero-owned-heap-memory at rest.
    if (scope_needs_dynamic_cleanup(s_pop)) {
        reset_dirty_scope_to_clean_pod(s_pop, g_st.exe_base);
    }
    if (scope_needs_dynamic_cleanup(s_planet)) {
        reset_dirty_scope_to_clean_pod(s_planet, g_st.exe_base);
    }

    if (using_tls) {
        tls_ethic_scopes.in_use = false;
    }
    if (prof_node && prof_end) {
        prof_end(nullptr, prof_node);
    }

    g_stats.ethic_attr_scope_reuses.fetch_add(1, std::memory_order_relaxed);
    return (val > 0) ? val : 0;
}

int64_t* __fastcall hk_ethic_calc_pop_attraction(
    const void* ethic_ptr,
    int64_t*    out_fp,
    const void* pop_group,
    uint32_t    planet_h)
{
    g_stats.ethic_attr_calls.fetch_add(1, std::memory_order_relaxed);
    EthicCalcAttractionFn orig_fn = g_st.test_mode ? g_st.test_env.orig_ethic_calc_attr : g_st.orig_ethic_calc_attr;
    if (!ethic_ptr || !out_fp) {
        return orig_fn ? orig_fn(ethic_ptr, out_fp, pop_group, planet_h) : out_fp;
    }

    const auto* ethic   = static_cast<const uint8_t*>(ethic_ptr);
    const bool  prof_on = (read_script_profiler_flag() != 0u);
    const bool  ver_cfg = g_st.test_mode ? g_st.test_env.verify_mode : g_st.verify_mode;
    const bool  do_verify = (!prof_on) && ver_cfg && (orig_fn != nullptr);

    const int64_t fast_val = eval_ethic_pop_attraction_fast(ethic, pop_group, planet_h, /*allow_script_prof=*/!do_verify);
    *out_fp = fast_val;

    if (do_verify) {
        g_stats.verify_checks.fetch_add(1, std::memory_order_relaxed);
        int64_t ref_val = 0;
        orig_fn(ethic_ptr, &ref_val, pop_group, planet_h);
        if (fast_val != ref_val) {
            g_stats.verify_mismatches.fetch_add(1, std::memory_order_relaxed);
            if (g_st.log_fn) {
                g_st.log_fn("[stellaris_mt][S7M2b][VERIFY-FAIL] CEthic::CalcPopAttraction mismatch: fast=%lld ref=%lld ethic=%p",
                            static_cast<long long>(fast_val), static_cast<long long>(ref_val), ethic_ptr);
            }
            *out_fp = ref_val;
        }
    }

    return out_fp;
}

// ============================================================================
// S7M2c: CModifierNode::AddModifier (0x004966c0, enclosing 0x004966d9)
//   Dense L1 mod_id -> cat_mask Table + Content-Validated Static Modifier Cache
// ============================================================================
struct StaticModMaskSlot {
    const void*    src_ptr      = nullptr;
    const int32_t* ids_ptr      = nullptr;
    int32_t        n_ids        = -1;
    uint32_t       cat_mask     = 0;
    uint64_t       content_hash = 0;
};

struct ModMaskTlsCache {
    static constexpr size_t kDenseDefCap  = 16384u; // 16K * 8B = 128 KiB L2-resident (first 4K = 32 KiB L1-resident)
    static constexpr size_t kStaticModCap = 512u;   // power-of-2
    uint32_t                reset_epoch   = 0;
    const uint8_t*          defs_base     = nullptr;
    // Upper 32 bits: valid tag (1u); lower 32 bits: full 32-bit cat_mask (preserves bit 31!).
    uint64_t                dense_def_cat[kDenseDefCap]{};
    StaticModMaskSlot       static_slots[kStaticModCap]{};

    void ensure_fresh(const uint8_t* cur_defs) noexcept {
        const uint32_t re = g_cache_reset_epoch.load(std::memory_order_relaxed);
        if (reset_epoch != re || defs_base != cur_defs) {
            std::memset(dense_def_cat, 0, sizeof(dense_def_cat));
            for (auto& s : static_slots) s.src_ptr = nullptr;
            reset_epoch = re;
            defs_base   = cur_defs;
        }
    }

    uint32_t lookup_def_cat(const uint8_t* defs, int32_t id, uint64_t* dense_hits) noexcept {
        if (id >= 0 && static_cast<size_t>(id) < kDenseDefCap) {
            const uint64_t packed = dense_def_cat[static_cast<size_t>(id)];
            if ((packed >> 32) != 0ULL) {
                ++(*dense_hits);
                return static_cast<uint32_t>(packed & 0xFFFFFFFFULL);
            }
            const uint32_t cat = *reinterpret_cast<const uint32_t*>(
                defs + static_cast<ptrdiff_t>(id) * static_cast<ptrdiff_t>(rva::kModDefStride) + rva::kModDefCatMaskOff);
            dense_def_cat[static_cast<size_t>(id)] = (1ULL << 32) | static_cast<uint64_t>(cat);
            return cat;
        }
        return *reinterpret_cast<const uint32_t*>(
            defs + static_cast<ptrdiff_t>(id) * static_cast<ptrdiff_t>(rva::kModDefStride) + rva::kModDefCatMaskOff);
    }
};

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) ModNodeThreadSlot {
    uint64_t         modnode_add_calls       = 0;
    uint64_t         modnode_empty_skips     = 0;
    uint64_t         modnode_cat_noop_skips  = 0;
    uint64_t         modnode_mask_cache_hits = 0;
    uint64_t         modnode_dense_def_hits  = 0;
    ModMaskTlsCache* mask_cache              = nullptr;
};
#pragma warning(pop)

constexpr size_t kTebTlsSlotsOff      = 0x1480u;
constexpr size_t kMaxModNodeTlsSlots  = 256u;
ModNodeThreadSlot     g_mod_tls_slots[kMaxModNodeTlsSlots]{};
std::atomic<uint32_t> g_mod_tls_count{0};

inline bool probe_s7m_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) return false;
    constexpr uintptr_t kSentinel = 0x57B2C0DE13572468ULL;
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

inline ModNodeThreadSlot* get_mod_tls_slot() noexcept {
    if (g_st.fast_teb_tls) {
        auto* s = reinterpret_cast<ModNodeThreadSlot*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOff + g_st.tls_idx * 8u)));
        if (s) return s;
    } else if (g_st.tls_idx != TLS_OUT_OF_INDEXES) {
        const DWORD gle = GetLastError();
        auto* s = static_cast<ModNodeThreadSlot*>(TlsGetValue(g_st.tls_idx));
        SetLastError(gle);
        if (s) return s;
    }
    if (g_st.tls_idx != TLS_OUT_OF_INDEXES) {
        const DWORD gle = GetLastError();
        const uint32_t idx = g_mod_tls_count.fetch_add(1u, std::memory_order_relaxed);
        ModNodeThreadSlot* s = &g_mod_tls_slots[idx < kMaxModNodeTlsSlots ? idx : (kMaxModNodeTlsSlots - 1u)];
        TlsSetValue(g_st.tls_idx, s);
        SetLastError(gle);
        return s;
    }
    static thread_local ModNodeThreadSlot* t_fallback = nullptr;
    if (!t_fallback) {
        const uint32_t idx = g_mod_tls_count.fetch_add(1u, std::memory_order_relaxed);
        t_fallback = &g_mod_tls_slots[idx < kMaxModNodeTlsSlots ? idx : (kMaxModNodeTlsSlots - 1u)];
    }
    return t_fallback;
}

inline ModMaskTlsCache* ensure_mod_mask_cache(ModNodeThreadSlot* ts) noexcept {
    if (ts->mask_cache) return ts->mask_cache;
    const DWORD gle = GetLastError();
    ts->mask_cache = new (std::nothrow) ModMaskTlsCache();
    SetLastError(gle);
    return ts->mask_cache;
}

inline uint64_t hash_mod_ids_exact(const int32_t* ids, int32_t n) noexcept {
    uint64_t h = 0xCBF29CE484222325ULL ^ static_cast<uint64_t>(static_cast<uint32_t>(n));
    int32_t i = 0;
    for (; i + 1 < n; i += 2) {
        uint64_t pair64 = 0;
        std::memcpy(&pair64, ids + i, sizeof(uint64_t));
        h ^= pair64;
        h *= 0x100000001B3ULL;
    }
    if (i < n) {
        h ^= static_cast<uint64_t>(static_cast<uint32_t>(ids[i]));
        h *= 0x100000001B3ULL;
    }
    return h;
}

inline uint32_t compute_mod_cat_mask_vanilla_ref(const int32_t* ids, int32_t n_ids, const uint8_t* defs) noexcept;

inline uint32_t compute_mod_cat_mask_fast(
    ModNodeThreadSlot* ts,
    const void*        src_ptr,
    const int32_t*     ids,
    int32_t            n_ids,
    const uint8_t*     defs) noexcept
{
    ModMaskTlsCache* const cache = ensure_mod_mask_cache(ts);
    if (!cache) {
        return compute_mod_cat_mask_vanilla_ref(ids, n_ids, defs);
    }
    cache->ensure_fresh(defs);

    if (n_ids == 1) {
        return cache->lookup_def_cat(defs, ids[0], &ts->modnode_dense_def_hits);
    }

    if (n_ids <= 16) {
        const uint64_t chash = hash_mod_ids_exact(ids, n_ids);
        const size_t sidx = static_cast<size_t>(
            mix64(reinterpret_cast<uintptr_t>(src_ptr) ^ chash)) & (ModMaskTlsCache::kStaticModCap - 1u);
        StaticModMaskSlot& slot = cache->static_slots[sidx];
        if (slot.src_ptr == src_ptr &&
            slot.ids_ptr == ids &&
            slot.n_ids == n_ids &&
            slot.content_hash == chash)
        {
            ++ts->modnode_mask_cache_hits;
            return slot.cat_mask;
        }

        uint32_t mask = 0u;
        for (int32_t i = 0; i < n_ids; ++i) {
            mask |= cache->lookup_def_cat(defs, ids[i], &ts->modnode_dense_def_hits);
        }
        slot.src_ptr      = src_ptr;
        slot.ids_ptr      = ids;
        slot.n_ids        = n_ids;
        slot.cat_mask     = mask;
        slot.content_hash = chash;
        return mask;
    }

    uint32_t mask = 0u;
    for (int32_t i = 0; i < n_ids; ++i) {
        mask |= cache->lookup_def_cat(defs, ids[i], &ts->modnode_dense_def_hits);
    }
    return mask;
}

inline uint32_t compute_mod_cat_mask_vanilla_ref(const int32_t* ids, int32_t n_ids, const uint8_t* defs) noexcept {
    uint32_t ebx = 0u;
    for (int32_t i = 0; i < n_ids; ++i) {
        ebx |= *reinterpret_cast<const uint32_t*>(
            defs + static_cast<ptrdiff_t>(ids[i]) * static_cast<ptrdiff_t>(rva::kModDefStride) + rva::kModDefCatMaskOff);
    }
    return ebx;
}

void __fastcall hk_mod_node_add_modifier(
    void*       node_ptr,
    const void* src_ptr,
    int64_t     scale,
    uint32_t    inc_mask)
{
    ModNodeThreadSlot* const ts = get_mod_tls_slot();
    ++ts->modnode_add_calls;

    ModNodeAddModifierFn orig_fn = g_st.test_mode ? g_st.test_env.orig_mod_node_add : g_st.orig_mod_node_add;
    ModAddModifierFn     add_fn  = g_st.test_mode ? g_st.test_env.fn_mod_add_modifier : g_st.fn_mod_add_modifier;
    ModNodeMarkDirtyFn   dirty_fn= g_st.test_mode ? g_st.test_env.fn_mod_node_mark_dirty : g_st.fn_mod_node_mark_dirty;

    if (!node_ptr || !src_ptr || !add_fn || !dirty_fn) {
        if (orig_fn) orig_fn(node_ptr, src_ptr, scale, inc_mask);
        return;
    }

    auto*       node = static_cast<uint8_t*>(node_ptr);
    const auto* src  = static_cast<const uint8_t*>(src_ptr);

    // Guard polymorphic subclasses in live stellaris.exe: only run fast-path on standard CModifier
    if (!g_st.test_mode && g_st.exe_base != 0) {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(src);
        if (vt != (g_st.exe_base + rva::kCModifierVtable)) {
            if (orig_fn) orig_fn(node_ptr, src_ptr, scale, inc_mask);
            return;
        }
    }

    const int32_t n_ids  = *reinterpret_cast<const int32_t*>(src + rva::kModIdsCountOff);
    const int32_t n_vals = *reinterpret_cast<const int32_t*>(src + rva::kModValsCountOff);
    if (n_ids < 0 || n_ids != n_vals) {
        if (orig_fn) orig_fn(node_ptr, src_ptr, scale, inc_mask);
        return;
    }

    const bool do_verify = g_st.test_mode ? g_st.test_env.verify_mode : g_st.verify_mode;

    // Fast Skip 1: Empty source CModifier (n_ids == 0 && n_vals == 0)
    if (n_ids == 0) {
        ++ts->modnode_empty_skips;
        if (do_verify && orig_fn) {
            g_stats.verify_checks.fetch_add(1, std::memory_order_relaxed);
            const int32_t dst_before = *reinterpret_cast<const int32_t*>(node + rva::kModNodeEmbeddedModOff + rva::kModIdsCountOff);
            orig_fn(node_ptr, src_ptr, scale, inc_mask);
            const int32_t dst_after  = *reinterpret_cast<const int32_t*>(node + rva::kModNodeEmbeddedModOff + rva::kModIdsCountOff);
            if (dst_before != dst_after) {
                g_stats.verify_mismatches.fetch_add(1, std::memory_order_relaxed);
            }
        }
        return;
    }

    const int32_t* ids  = *reinterpret_cast<const int32_t* const*>(src + rva::kModIdsDataOff);
    const uint8_t* defs = read_global_ptr(rva::kModDefsTablePtr, g_st.test_env.mod_defs_table_ptr);
    const uint8_t* mgr  = read_global_ptr(rva::kModNodeManagerPtr, g_st.test_env.mod_node_mgr_ptr);
    if (!ids || !defs) {
        if (orig_fn) orig_fn(node_ptr, src_ptr, scale, inc_mask);
        return;
    }

    const bool track_dirty = (mgr != nullptr) && (*reinterpret_cast<const uint8_t*>(mgr + rva::kModNodeMgrTrackDirtyOff) != 0u);
    const uint32_t cat_mask   = compute_mod_cat_mask_fast(ts, src_ptr, ids, n_ids, defs);
    const uint32_t dst_accept = *reinterpret_cast<const uint32_t*>(node + rva::kModNodeAcceptMaskOff);
    const uint32_t eff_dirty  = dst_accept & cat_mask & inc_mask;

    if (do_verify) {
        g_stats.verify_checks.fetch_add(1, std::memory_order_relaxed);
        const uint32_t ref_cat = compute_mod_cat_mask_vanilla_ref(ids, n_ids, defs);
        if (cat_mask != ref_cat) {
            g_stats.verify_mismatches.fetch_add(1, std::memory_order_relaxed);
            if (g_st.log_fn) {
                g_st.log_fn("[stellaris_mt][S7M2c][VERIFY-FAIL] ModNode cat_mask mismatch: fast=0x%08x ref=0x%08x",
                            cat_mask, ref_cat);
            }
            if (orig_fn) {
                orig_fn(node_ptr, src_ptr, scale, inc_mask);
                return;
            }
        }
    }

    // Fast Skip 2: Disjoint category masks -> 0x002ca070 matches 0 entries AND 0x002d2d30 gets edx==0
    if (eff_dirty == 0u) {
        ++ts->modnode_cat_noop_skips;
        if (do_verify && orig_fn) {
            const int32_t dst_before = *reinterpret_cast<const int32_t*>(node + rva::kModNodeEmbeddedModOff + rva::kModIdsCountOff);
            orig_fn(node_ptr, src_ptr, scale, inc_mask);
            const int32_t dst_after  = *reinterpret_cast<const int32_t*>(node + rva::kModNodeEmbeddedModOff + rva::kModIdsCountOff);
            if (dst_before != dst_after) {
                g_stats.verify_mismatches.fetch_add(1, std::memory_order_relaxed);
            }
        }
        return;
    }

    add_fn(node + rva::kModNodeEmbeddedModOff,
           src_ptr,
           node + rva::kModNodeFreelistOff,
           scale,
           inc_mask,
           0u,
           nullptr);

    if (track_dirty) {
        dirty_fn(node_ptr, eff_dirty);
    }
}

} // namespace

// ============================================================================
// EthicComboInterner Implementation (128-bit Fast Path + >128 Dynamic Overflow)
// ============================================================================
EthicComboInterner::EthicComboInterner() noexcept {
    InitializeSRWLock(&lock_);
    mask_table_.resize(256u);
    combo_masks_.resize(1u); // index 0 reserved for kInvalidComboId
}

void EthicComboInterner::reset() noexcept {
    AcquireSRWLockExclusive(&lock_);
    mask_table_.assign(256u, MaskHashSlot{});
    mask_count_ = 0u;
    overflow_list_.clear();
    combo_masks_.assign(1u, EthicComboBoundMasks{});
    total_combos_ = 0u;
    ReleaseSRWLockExclusive(&lock_);
}

void EthicComboInterner::rehash_mask_table_locked(uint32_t new_cap) {
    std::vector<MaskHashSlot> next(new_cap);
    const uint32_t mask = new_cap - 1u;
    for (const MaskHashSlot& old : mask_table_) {
        if (old.combo_id == 0u) continue;
        const uint64_t h = old.key.hash64();
        for (uint32_t step = 0; step <= mask; ++step) {
            MaskHashSlot& dst = next[(static_cast<uint32_t>(h) + step) & mask];
            if (dst.combo_id == 0u) {
                dst = old;
                break;
            }
        }
    }
    mask_table_.swap(next);
}

uint16_t EthicComboInterner::intern_mask128(const EthicMask128& mask_key) noexcept {
    if (mask_key.empty()) return kInvalidComboId;
    const uint64_t h = mask_key.hash64();

    // Shared-lock read fast path
    AcquireSRWLockShared(&lock_);
    if (!mask_table_.empty()) {
        const uint32_t mask = static_cast<uint32_t>(mask_table_.size()) - 1u;
        for (uint32_t step = 0; step <= mask; ++step) {
            const MaskHashSlot& s = mask_table_[(static_cast<uint32_t>(h) + step) & mask];
            if (s.combo_id == 0u) break;
            if (s.key == mask_key) {
                const uint16_t found = s.combo_id;
                ReleaseSRWLockShared(&lock_);
                return found;
            }
        }
    }
    ReleaseSRWLockShared(&lock_);

    // Exclusive insert path
    AcquireSRWLockExclusive(&lock_);
    if ((mask_count_ + 1u) * 2u > static_cast<uint32_t>(mask_table_.size())) {
        rehash_mask_table_locked(static_cast<uint32_t>(mask_table_.size()) * 2u);
    }
    const uint32_t mask = static_cast<uint32_t>(mask_table_.size()) - 1u;
    for (uint32_t step = 0; step <= mask; ++step) {
        MaskHashSlot& s = mask_table_[(static_cast<uint32_t>(h) + step) & mask];
        if (s.combo_id == 0u) {
            if (total_combos_ >= kMaxComboId) {
                ReleaseSRWLockExclusive(&lock_);
                return kInvalidComboId;
            }
            const uint16_t cid = static_cast<uint16_t>(++total_combos_);
            s.key      = mask_key;
            s.combo_id = cid;
            ++mask_count_;
            combo_masks_.push_back(EthicComboBoundMasks{});
            ReleaseSRWLockExclusive(&lock_);
            return cid;
        }
        if (s.key == mask_key) {
            const uint16_t found = s.combo_id;
            ReleaseSRWLockExclusive(&lock_);
            return found;
        }
    }
    ReleaseSRWLockExclusive(&lock_);
    return kInvalidComboId;
}

uint16_t EthicComboInterner::intern_ethic_ids(const int32_t* ids, size_t count) noexcept {
    if (!ids || count == 0u) return kInvalidComboId;

    EthicMask128 fast_mask{};
    bool has_gt127 = false;
    bool any_valid = false;
    for (size_t i = 0; i < count; ++i) {
        if (ids[i] < 0) continue;
        any_valid = true;
        const uint32_t uid = static_cast<uint32_t>(ids[i]);
        if (!fast_mask.try_set(uid)) {
            has_gt127 = true;
            break;
        }
    }
    if (!any_valid) return kInvalidComboId;
    if (!has_gt127) {
        return intern_mask128(fast_mask);
    }

    // Dynamic overflow path for heavily modded games with ethic IDs >= 128
    std::vector<uint32_t> canon;
    canon.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        if (ids[i] >= 0) canon.push_back(static_cast<uint32_t>(ids[i]));
    }
    std::sort(canon.begin(), canon.end());
    canon.erase(std::unique(canon.begin(), canon.end()), canon.end());
    if (canon.empty()) return kInvalidComboId;

    uint64_t h = 0xCBF29CE484222325ULL;
    for (uint32_t v : canon) {
        h ^= static_cast<uint64_t>(v);
        h *= 0x100000001B3ULL;
    }

    AcquireSRWLockShared(&lock_);
    for (const OverflowCombo& oc : overflow_list_) {
        if (oc.hash == h && oc.sorted_ids == canon) {
            const uint16_t cid = oc.combo_id;
            ReleaseSRWLockShared(&lock_);
            return cid;
        }
    }
    ReleaseSRWLockShared(&lock_);

    AcquireSRWLockExclusive(&lock_);
    for (const OverflowCombo& oc : overflow_list_) {
        if (oc.hash == h && oc.sorted_ids == canon) {
            const uint16_t cid = oc.combo_id;
            ReleaseSRWLockExclusive(&lock_);
            return cid;
        }
    }
    if (total_combos_ >= kMaxComboId) {
        ReleaseSRWLockExclusive(&lock_);
        return kInvalidComboId;
    }
    const uint16_t cid = static_cast<uint16_t>(++total_combos_);
    OverflowCombo entry;
    entry.sorted_ids = std::move(canon);
    entry.hash       = h;
    entry.combo_id   = cid;
    overflow_list_.push_back(std::move(entry));
    combo_masks_.push_back(EthicComboBoundMasks{});
    ReleaseSRWLockExclusive(&lock_);
    return cid;
}

bool EthicComboInterner::bind_combo_masks(uint16_t combo_id, uint32_t pop_cat_mask, uint32_t country_cat_mask) noexcept {
    if (combo_id == kInvalidComboId) return false;
    AcquireSRWLockExclusive(&lock_);
    if (combo_id >= combo_masks_.size()) {
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }
    combo_masks_[combo_id] = { pop_cat_mask, country_cat_mask, true };
    ReleaseSRWLockExclusive(&lock_);
    return true;
}

bool EthicComboInterner::query_combo_masks(uint16_t combo_id, EthicComboBoundMasks* out_masks) const noexcept {
    if (combo_id == kInvalidComboId || !out_masks) return false;
    AcquireSRWLockShared(&lock_);
    if (combo_id >= combo_masks_.size() || !combo_masks_[combo_id].bound) {
        ReleaseSRWLockShared(&lock_);
        return false;
    }
    *out_masks = combo_masks_[combo_id];
    ReleaseSRWLockShared(&lock_);
    return true;
}

uint32_t EthicComboInterner::size() const noexcept {
    AcquireSRWLockShared(&lock_);
    const uint32_t n = total_combos_;
    ReleaseSRWLockShared(&lock_);
    return n;
}

size_t format_ethic_pop_attraction_key(const char* key_ptr, size_t key_len, char* out_buf, size_t out_cap) noexcept {
    static constexpr char kPrefix[] = "ethic.";
    static constexpr char kSuffix[] = ".pop_attraction";
    constexpr size_t kPreLen = sizeof(kPrefix) - 1u; // 6
    constexpr size_t kSufLen = sizeof(kSuffix) - 1u; // 15
    const size_t safe_len = key_ptr ? key_len : 0u;
    const size_t total = kPreLen + safe_len + kSufLen;
    if (out_buf && out_cap > total) {
        std::memcpy(out_buf, kPrefix, kPreLen);
        if (safe_len > 0u) {
            std::memcpy(out_buf + kPreLen, key_ptr, safe_len);
        }
        std::memcpy(out_buf + kPreLen + safe_len, kSuffix, kSufLen + 1u);
    }
    return total;
}

// ============================================================================
// Public Verification Table, Stats & Hermetic Test Wrappers
// ============================================================================
size_t get_s7m_species_ethic_verify_table(const S7MSpeciesEthicVerifyEntry** out_entries) noexcept {
    if (out_entries) *out_entries = kVerifyTable;
    return sizeof(kVerifyTable) / sizeof(kVerifyTable[0]);
}

EthicComboInterner& global_ethic_combo_interner() noexcept {
    static EthicComboInterner s_interner;
    return s_interner;
}

S7MSpeciesEthicStats get_s7m_species_ethic_stats() noexcept {
    S7MSpeciesEthicStats s{};
    s.species_calls            = g_stats.species_calls.load(std::memory_order_relaxed);
    s.species_cache_hits       = g_stats.species_cache_hits.load(std::memory_order_relaxed);
    s.species_fast_scans       = g_stats.species_fast_scans.load(std::memory_order_relaxed);
    s.species_fallbacks        = g_stats.species_fallbacks.load(std::memory_order_relaxed);

    s.popgroup_calls           = g_stats.popgroup_calls.load(std::memory_order_relaxed);
    s.popgroup_index_hits      = g_stats.popgroup_index_hits.load(std::memory_order_relaxed);
    s.popgroup_small_scans     = g_stats.popgroup_small_scans.load(std::memory_order_relaxed);
    s.popgroup_rebuilds        = g_stats.popgroup_rebuilds.load(std::memory_order_relaxed);
    s.popgroup_misses          = g_stats.popgroup_misses.load(std::memory_order_relaxed);

    s.ethic_attr_calls         = g_stats.ethic_attr_calls.load(std::memory_order_relaxed);
    s.ethic_attr_zero_mod_hits = g_stats.ethic_attr_zero_mod_hits.load(std::memory_order_relaxed);
    s.ethic_attr_scope_reuses  = g_stats.ethic_attr_scope_reuses.load(std::memory_order_relaxed);
    s.ethic_attr_prof_interns  = g_stats.ethic_attr_prof_interns.load(std::memory_order_relaxed);

    s.modnode_add_calls        = g_stats.modnode_add_calls.load(std::memory_order_relaxed);
    s.modnode_empty_skips      = g_stats.modnode_empty_skips.load(std::memory_order_relaxed);
    s.modnode_cat_noop_skips   = g_stats.modnode_cat_noop_skips.load(std::memory_order_relaxed);
    s.modnode_mask_cache_hits  = g_stats.modnode_mask_cache_hits.load(std::memory_order_relaxed);
    s.modnode_dense_def_hits   = g_stats.modnode_dense_def_hits.load(std::memory_order_relaxed);
    {
        uint32_t n = g_mod_tls_count.load(std::memory_order_relaxed);
        if (n > kMaxModNodeTlsSlots) n = static_cast<uint32_t>(kMaxModNodeTlsSlots);
        for (uint32_t i = 0; i < n; ++i) {
            const ModNodeThreadSlot& ts = g_mod_tls_slots[i];
            s.modnode_add_calls        += ts.modnode_add_calls;
            s.modnode_empty_skips      += ts.modnode_empty_skips;
            s.modnode_cat_noop_skips   += ts.modnode_cat_noop_skips;
            s.modnode_mask_cache_hits  += ts.modnode_mask_cache_hits;
            s.modnode_dense_def_hits   += ts.modnode_dense_def_hits;
        }
    }

    s.verify_checks            = g_stats.verify_checks.load(std::memory_order_relaxed);
    s.verify_mismatches        = g_stats.verify_mismatches.load(std::memory_order_relaxed);
    return s;
}

void reset_s7m_species_ethic_stats_for_test() noexcept {
    g_stats.species_calls.store(0, std::memory_order_relaxed);
    g_stats.species_cache_hits.store(0, std::memory_order_relaxed);
    g_stats.species_fast_scans.store(0, std::memory_order_relaxed);
    g_stats.species_fallbacks.store(0, std::memory_order_relaxed);

    g_stats.popgroup_calls.store(0, std::memory_order_relaxed);
    g_stats.popgroup_index_hits.store(0, std::memory_order_relaxed);
    g_stats.popgroup_small_scans.store(0, std::memory_order_relaxed);
    g_stats.popgroup_rebuilds.store(0, std::memory_order_relaxed);
    g_stats.popgroup_misses.store(0, std::memory_order_relaxed);

    g_stats.ethic_attr_calls.store(0, std::memory_order_relaxed);
    g_stats.ethic_attr_zero_mod_hits.store(0, std::memory_order_relaxed);
    g_stats.ethic_attr_scope_reuses.store(0, std::memory_order_relaxed);
    g_stats.ethic_attr_prof_interns.store(0, std::memory_order_relaxed);

    g_stats.modnode_add_calls.store(0, std::memory_order_relaxed);
    g_stats.modnode_empty_skips.store(0, std::memory_order_relaxed);
    g_stats.modnode_cat_noop_skips.store(0, std::memory_order_relaxed);
    g_stats.modnode_mask_cache_hits.store(0, std::memory_order_relaxed);
    g_stats.modnode_dense_def_hits.store(0, std::memory_order_relaxed);
    {
        uint32_t n = g_mod_tls_count.load(std::memory_order_relaxed);
        if (n > kMaxModNodeTlsSlots) n = static_cast<uint32_t>(kMaxModNodeTlsSlots);
        for (uint32_t i = 0; i < n; ++i) {
            g_mod_tls_slots[i].modnode_add_calls       = 0;
            g_mod_tls_slots[i].modnode_empty_skips     = 0;
            g_mod_tls_slots[i].modnode_cat_noop_skips  = 0;
            g_mod_tls_slots[i].modnode_mask_cache_hits = 0;
            g_mod_tls_slots[i].modnode_dense_def_hits  = 0;
        }
    }

    g_stats.verify_checks.store(0, std::memory_order_relaxed);
    g_stats.verify_mismatches.store(0, std::memory_order_relaxed);

    g_cache_reset_epoch.fetch_add(1, std::memory_order_relaxed);
    g_popgroup_miss_epoch.fetch_add(1, std::memory_order_relaxed);
}

void configure_s7m_test_env(const S7MTestEnv* env) noexcept {
    if (env) {
        g_st.test_mode = true;
        g_st.test_env  = *env;
    } else {
        g_st.test_mode = false;
        g_st.test_env  = S7MTestEnv{};
    }
    g_cache_reset_epoch.fetch_add(1, std::memory_order_relaxed);
    g_popgroup_miss_epoch.fetch_add(1, std::memory_order_relaxed);
}

int32_t test_invoke_get_unique_base_species(const void* country, int32_t max_out, void** out_buf) noexcept {
    return hk_country_get_unique_base_species(country, max_out, out_buf, nullptr);
}

void* test_invoke_colony_find_pop_group(const void* colony, const void* key_req) noexcept {
    return hk_colony_find_pop_group(colony, key_req);
}

int64_t* test_invoke_ethic_calc_pop_attraction(const void* ethic, int64_t* out_fp, const void* pop_group, uint32_t planet_h) noexcept {
    return hk_ethic_calc_pop_attraction(ethic, out_fp, pop_group, planet_h);
}

void test_invoke_mod_node_add_modifier(void* node, const void* src, int64_t scale, uint32_t inc_mask) noexcept {
    hk_mod_node_add_modifier(node, src, scale, inc_mask);
}

// ============================================================================
// Module Lifecycle (init / shutdown / append_json)
// ============================================================================
OptModuleResult init_s7m_species_ethic(const MtContext& ctx) {
    OptModuleResult res{};
    res.name    = "s7m_species_ethic";
    res.enabled = mts_env_bool(L"MTS_OPT_S7_MONTHLY", true) &&
                  mts_env_bool(L"MTS_OPT_S7_MONTHLY_SPECIES", true);
    if (!res.enabled) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S7_MONTHLY / MTS_OPT_S7_MONTHLY_SPECIES=0)");
        return res;
    }

    if (ctx.exe_base == 0) {
        std::snprintf(res.summary, sizeof(res.summary), "skipped (exe_base == 0)");
        return res;
    }

    g_st.exe_base     = ctx.exe_base;
    g_st.log_fn       = ctx.log_fn;
    g_st.enabled      = true;
    g_st.test_mode    = false;
    g_st.verify_mode  = mts_env_bool(L"MTS_S7_MONTHLY_VERIFY", false);
    g_st.opt_species  = mts_env_bool(L"MTS_OPT_S7M_SPECIES", true);
    g_st.opt_popgroup = mts_env_bool(L"MTS_OPT_S7M_POPGROUP", true);
    g_st.opt_ethic    = mts_env_bool(L"MTS_OPT_S7M_ETHIC", true);
    if (g_st.tls_idx == TLS_OUT_OF_INDEXES) {
        g_st.tls_idx      = TlsAlloc();
        g_st.fast_teb_tls = probe_s7m_fast_teb_tls(g_st.tls_idx);
    }

    // Resolve audited engine helpers
    g_st.fn_mod_add_modifier    = reinterpret_cast<ModAddModifierFn>(ctx.exe_base + rva::kModAddModifier);
    g_st.fn_mod_node_mark_dirty = reinterpret_cast<ModNodeMarkDirtyFn>(ctx.exe_base + rva::kModNodeMarkDirty);
    g_st.fn_scope_vec_dtor      = reinterpret_cast<ScopeVecDestroyFn>(ctx.exe_base + rva::kScopeVecDestroy);
    g_st.fn_scope_extra_free    = reinterpret_cast<ScopeExtraFreeFn>(ctx.exe_base + rva::kScopeExtraFree);
    g_st.fn_crt_malloc          = reinterpret_cast<CrtMallocFn>(ctx.exe_base + rva::kCrtMalloc);
    g_st.fn_script_prof_ctor    = reinterpret_cast<ScriptProfCtorFn>(ctx.exe_base + rva::kScriptProfNodeCtor);
    g_st.fn_script_prof_end     = reinterpret_cast<ScriptProfEndFn>(ctx.exe_base + rva::kScriptProfNodeEnd);

    const HookTxMark tx = mts_hook_tx_begin();

    if (g_st.opt_species) {
        if (mts_install_detour(
                "S7M1_CountryGetUniqueBaseSpecies",
                ctx.exe_base + rva::kCountryGetUniqueBaseSpecies,
                reinterpret_cast<void*>(&hk_country_get_unique_base_species),
                reinterpret_cast<void**>(&g_st.orig_get_unique_species),
                kSigCountryGetUniqueBaseSpecies,
                sizeof(kSigCountryGetUniqueBaseSpecies)))
        {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    }

    if (g_st.opt_popgroup) {
        if (mts_install_detour(
                "S7M2a_ColonyFindPopGroup",
                ctx.exe_base + rva::kColonyFindPopGroup,
                reinterpret_cast<void*>(&hk_colony_find_pop_group),
                reinterpret_cast<void**>(&g_st.orig_find_pop_group),
                kSigColonyFindPopGroup,
                sizeof(kSigColonyFindPopGroup)))
        {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    }

    if (g_st.opt_ethic) {
        if (mts_install_detour(
                "S7M2b_EthicCalcPopAttraction",
                ctx.exe_base + rva::kEthicCalcPopAttraction,
                reinterpret_cast<void*>(&hk_ethic_calc_pop_attraction),
                reinterpret_cast<void**>(&g_st.orig_ethic_calc_attr),
                kSigEthicCalcPopAttraction,
                sizeof(kSigEthicCalcPopAttraction)))
        {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts_install_detour(
                "S7M2c_ModNodeAddModifier",
                ctx.exe_base + rva::kModNodeAddModifier,
                reinterpret_cast<void*>(&hk_mod_node_add_modifier),
                reinterpret_cast<void**>(&g_st.orig_mod_node_add),
                kSigModNodeAddModifier,
                sizeof(kSigModNodeAddModifier)))
        {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    }

    if (res.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_st.orig_get_unique_species = nullptr;
        g_st.orig_find_pop_group     = nullptr;
        g_st.orig_ethic_calc_attr    = nullptr;
        g_st.orig_mod_node_add       = nullptr;
        g_st.opt_species             = false;
        g_st.opt_popgroup            = false;
        g_st.opt_ethic               = false;
        res.hooks_ok                 = 0u;
    }

    res.installed  = (res.hooks_ok > 0u && res.hooks_failed == 0u);
    g_st.installed = res.installed;
    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "S7M1+S7M2 species/popgroup/ethic installed (%u ok, %u failed, verify=%d)",
        res.hooks_ok,
        res.hooks_failed,
        g_st.verify_mode ? 1 : 0);
    return res;
}

void shutdown_s7m_species_ethic(bool process_terminating) {
    g_st.installed = false;
    g_st.enabled   = false;
    if (!process_terminating) {
        g_cache_reset_epoch.fetch_add(1, std::memory_order_relaxed);
        g_ethic_prof_cache.reset();
        global_ethic_combo_interner().reset();
    }
}

void append_s7m_species_ethic_json(char* buf, size_t buf_cap, size_t* pos) {
    const S7MSpeciesEthicStats s = get_s7m_species_ethic_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "\"s7m_species_ethic\":{"
        "\"enabled\":%s,\"installed\":%s,\"verify_mode\":%s,"
        "\"species_calls\":%llu,\"species_cache_hits\":%llu,\"species_fast_scans\":%llu,"
        "\"popgroup_calls\":%llu,\"popgroup_index_hits\":%llu,\"popgroup_small_scans\":%llu,"
        "\"popgroup_rebuilds\":%llu,\"popgroup_misses\":%llu,"
        "\"ethic_attr_calls\":%llu,\"ethic_attr_zero_mod_hits\":%llu,"
        "\"ethic_attr_scope_reuses\":%llu,\"ethic_attr_prof_interns\":%llu,"
        "\"modnode_add_calls\":%llu,\"modnode_empty_skips\":%llu,"
        "\"modnode_cat_noop_skips\":%llu,\"modnode_mask_cache_hits\":%llu,"
        "\"modnode_dense_def_hits\":%llu,\"ethic_interned_combos\":%u,"
        "\"verify_checks\":%llu,\"verify_mismatches\":%llu"
        "}",
        g_st.enabled ? "true" : "false",
        g_st.installed ? "true" : "false",
        g_st.verify_mode ? "true" : "false",
        static_cast<unsigned long long>(s.species_calls),
        static_cast<unsigned long long>(s.species_cache_hits),
        static_cast<unsigned long long>(s.species_fast_scans),
        static_cast<unsigned long long>(s.popgroup_calls),
        static_cast<unsigned long long>(s.popgroup_index_hits),
        static_cast<unsigned long long>(s.popgroup_small_scans),
        static_cast<unsigned long long>(s.popgroup_rebuilds),
        static_cast<unsigned long long>(s.popgroup_misses),
        static_cast<unsigned long long>(s.ethic_attr_calls),
        static_cast<unsigned long long>(s.ethic_attr_zero_mod_hits),
        static_cast<unsigned long long>(s.ethic_attr_scope_reuses),
        static_cast<unsigned long long>(s.ethic_attr_prof_interns),
        static_cast<unsigned long long>(s.modnode_add_calls),
        static_cast<unsigned long long>(s.modnode_empty_skips),
        static_cast<unsigned long long>(s.modnode_cat_noop_skips),
        static_cast<unsigned long long>(s.modnode_mask_cache_hits),
        static_cast<unsigned long long>(s.modnode_dense_def_hits),
        global_ethic_combo_interner().size(),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts::s7m
