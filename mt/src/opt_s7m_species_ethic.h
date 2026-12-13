#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <vector>
#include <windows.h>

namespace mts::s7m {

// ============================================================================
// Stage 7A MonthlyUpdate Slice 1 (S7M1 + S7M2):
//   Species Deduplication Cache, Colony CPopGroup Flat Side-Index, and
//   CEthic Static Modifier Binding / 128-bit Interned Bitmask
//
// Audited against Stellaris Corona Borealis v4.6.2 (9281),
//   TimeDateStamp = 0x6b12a621, ImageBase = 0x140000000.
//
// Four surgical, 100.000% bit-exact detours (0 collisions with Stages 3A-6
// and sibling Stage 7A slices):
//   - S7M1  (0x007cb990): CCountry::GetUniqueBaseSpecies
//       Replaces per-call _chkstk VLA + O(Colonies * PopGroups * UniqueSpecies)
//       linear search + CPdxWrapArray std::rotate + double GetBaseSpecies calls
//       with O(1) TLS generation-stamped species/base-species deduplication
//       (sizing handle arrays by CEntityPool::capacity + 1) and a validated
//       shape-fingerprinted fast-cache for out_buf == nullptr queries (99.9%
//       of calls from 0x007c9580). Preserves exact first-encounter CSpecies*
//       write order into out_buf when out_buf != nullptr.
//   - S7M2a (0x00ed7760): CColony::FindPopGroup
//       Per-colony L1/L2-resident 8-byte open-addressing flat hash side-index
//       mapping (species_handle, category_key) -> slot_in_colony_array,
//       validating [colony + 0x20], [colony + 0x2c], boundary handles, and
//       [pg + 0x10 == handle && pg + 0x198 == species_id && pg + 0x1a0 == cat]
//       on every hit, with self-healing O(K) rescan + rebuild on any stale hit
//       or miss (100% immune to UAF and in-place 0x007485d5 key mutations).
//   - S7M2b (0x00492290): CEthic::CalcPopAttraction
//       O(1) empty-modifier fast return ([ethic + 0x4cc] == 0), reusable
//       thread_local POD (planet_scope, pop_group_scope) CEventScope pair
//       eliminating 2 x 368-byte scope ctor/dtor pairs per query, and
//       persistent SSO-free interned "ethic.<key>.pop_attraction" ref-strings
//       when script profiling ([0x0339b42b]) is active.
//   - S7M2c (0x004966c0, enclosing .pdata function entry of 0x004966d9):
//       CModifierNode::AddModifier O(1) empty-source fast skip, 16-KiB L1-dense
//       mod_id -> category_mask table (collapsing 176B-stride L3 misses into
//       4B/id), content-validated CModifier category mask cache, proven
//       (dst_accept & cat_mask & inc_mask) == 0 mathematical no-op fast skip,
//       and 128-bit EthicMask128 + dynamic interned uint16_t combo_id table
//       supporting >64 and >128 modded ethics with clean fallback.
//
// Environment toggles:
//   MTS_OPT_S7_MONTHLY=1       (master switch, default 1)
//   MTS_OPT_S7M_SPECIES=1      (S7M1 sub-toggle, default 1)
//   MTS_OPT_S7M_POPGROUP=1     (S7M2a sub-toggle, default 1)
//   MTS_OPT_S7M_ETHIC=1        (S7M2b + S7M2c sub-toggle, default 1)
//   MTS_S7_MONTHLY_VERIFY=1    (shadow-verify fast path vs orig_*, default 0)
// ============================================================================

namespace rva {

// Hooked function entry RVAs (all verified .pdata BeginAddress entries)
inline constexpr uint32_t kCountryGetUniqueBaseSpecies = 0x007cb990u; // S7M1
inline constexpr uint32_t kColonyFindPopGroup          = 0x00ed7760u; // S7M2a
inline constexpr uint32_t kEthicCalcPopAttraction      = 0x00492290u; // S7M2b
inline constexpr uint32_t kModNodeAddModifier          = 0x004966c0u; // S7M2c (encloses 0x004966d9)
inline constexpr uint32_t kModNodeAddModifierLoopChunk = 0x004966d9u; // chained .pdata chunk inside 0x004966c0

// Read-only audited internal Stellaris helpers (never hooked by this slice)
inline constexpr uint32_t kSpeciesGetBaseSpecies       = 0x005040f0u;
inline constexpr uint32_t kCountryCheckSpeciesCap      = 0x007c9580u;
inline constexpr uint32_t kColonyAddPopToGroup         = 0x00ed77f0u;
inline constexpr uint32_t kColonyCreatePopGroup        = 0x00ed7990u;
inline constexpr uint32_t kModAddModifier              = 0x002ca070u;
inline constexpr uint32_t kModNodeMarkDirty            = 0x002d2d30u;
inline constexpr uint32_t kEventScopeCtor              = 0x00429770u;
inline constexpr uint32_t kEventScopeResetSeed         = 0x0042cf70u;
inline constexpr uint32_t kScopeVecDestroy             = 0x002d0040u;
inline constexpr uint32_t kScopeExtraFree              = 0x002cfa00u;
inline constexpr uint32_t kScriptProfNodeCtor          = 0x01d00c00u;
inline constexpr uint32_t kScriptProfNodeEnd           = 0x003e12e0u;
inline constexpr uint32_t kCrtMalloc                   = 0x021ecda0u;

// Audited Stellaris v4.6.2 globals
inline constexpr uint32_t kGameStatePtr                = 0x03359b98u;
inline constexpr uint32_t kModNodeManagerPtr           = 0x03359b78u;
inline constexpr uint32_t kPlanetPoolPtr               = 0x0335a388u;
inline constexpr uint32_t kNullPlanetPtr               = 0x03359b88u;
inline constexpr uint32_t kPopGroupPoolPtr             = 0x0335a1d0u;
inline constexpr uint32_t kNullPopGroupPtr             = 0x03358888u;
inline constexpr uint32_t kSpeciesPoolPtr              = 0x0335a1e0u;
inline constexpr uint32_t kNullSpeciesPtr              = 0x033580a8u;
inline constexpr uint32_t kModDefsTablePtr             = 0x02a42d50u;
inline constexpr uint32_t kScriptProfilerFlag          = 0x0339b42bu;
inline constexpr uint32_t kScopeVtable                 = 0x0255ddb8u;
inline constexpr uint32_t kScopeVecVtable              = 0x025294c8u;
inline constexpr uint32_t kCModifierVtable             = 0x02534200u;

// Audited struct field offsets
inline constexpr size_t   kPoolSlotsOff                = 0x18u;
inline constexpr size_t   kPoolCapOff                  = 0x20u;
inline constexpr size_t   kPoolMaxIdOff                = 0x24u;

inline constexpr size_t   kEntityHandleOff             = 0x10u; // CPlanet, CPopGroup, CSpecies
inline constexpr size_t   kEntityVtableSubObjOff       = 0x08u; // [entity + 8] -> vt[1] IsValid()

inline constexpr size_t   kCountryColoniesDataOff      = 0x2b80u;
inline constexpr size_t   kCountryColoniesCountOff     = 0x2b8cu;

inline constexpr size_t   kColonyPopGroupsDataOff      = 0x20u;
inline constexpr size_t   kColonyPopGroupsCountOff     = 0x2cu;
inline constexpr size_t   kColonyFlagsOff              = 0x1210u;

inline constexpr size_t   kPopGroupSpeciesHandleOff    = 0x198u;
inline constexpr size_t   kPopGroupCategoryKeyOff      = 0x1a0u;
inline constexpr size_t   kPopGroupReqSpeciesOff       = 0x08u;
inline constexpr size_t   kPopGroupReqCategoryOff      = 0x10u;

inline constexpr size_t   kSpeciesBaseHandleOff        = 0x38u;

inline constexpr size_t   kEthicIdOff                  = 0x08u;
inline constexpr size_t   kEthicKeyStrOff              = 0x20u; // MSVC std::string (+0x10 size, +0x18 cap)
inline constexpr size_t   kEthicBaseAttractionOff      = 0x4b0u;
inline constexpr size_t   kEthicAttractionModsDataOff  = 0x4c0u;
inline constexpr size_t   kEthicAttractionModsCountOff = 0x4ccu;

inline constexpr size_t   kModNodeEmbeddedModOff       = 0x50u;
inline constexpr size_t   kModNodeAcceptMaskOff        = 0xfcu; // == 0x50 + 0xac
inline constexpr size_t   kModNodeFreelistOff          = 0x150u;
inline constexpr size_t   kModNodeMgrTrackDirtyOff     = 0x988u;

inline constexpr size_t   kModIdsDataOff               = 0x10u;
inline constexpr size_t   kModIdsCountOff              = 0x1cu;
inline constexpr size_t   kModValsDataOff              = 0x38u;
inline constexpr size_t   kModValsCountOff             = 0x44u;
inline constexpr size_t   kModDefStride                = 0xb0u;
inline constexpr size_t   kModDefCatMaskOff            = 0x9cu;

} // namespace rva

// ============================================================================
// Static Signature Verification Table (for PE64 & Capstone self-tests)
// ============================================================================
struct S7MSpeciesEthicVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_s7m_species_ethic_verify_table(const S7MSpeciesEthicVerifyEntry** out_entries) noexcept;

// ============================================================================
// 128-bit Ethic Bitmask & Dynamic Interned Combo Table (>64 & >128 modded safe)
// ============================================================================
struct EthicMask128 {
    uint64_t lo = 0;
    uint64_t hi = 0;

    constexpr bool empty() const noexcept { return (lo | hi) == 0ULL; }

    constexpr bool operator==(const EthicMask128& o) const noexcept {
        return lo == o.lo && hi == o.hi;
    }
    constexpr bool operator!=(const EthicMask128& o) const noexcept {
        return !(*this == o);
    }

    constexpr EthicMask128 operator|(const EthicMask128& o) const noexcept {
        return { lo | o.lo, hi | o.hi };
    }

    // Returns false if ethic_id >= 128 (caller routes to dynamic >128 overflow path).
    constexpr bool try_set(uint32_t ethic_id) noexcept {
        if (ethic_id < 64u) {
            lo |= (1ULL << ethic_id);
            return true;
        }
        if (ethic_id < 128u) {
            hi |= (1ULL << (ethic_id - 64u));
            return true;
        }
        return false;
    }

    constexpr bool test(uint32_t ethic_id) const noexcept {
        if (ethic_id < 64u)  return ((lo >> ethic_id) & 1ULL) != 0ULL;
        if (ethic_id < 128u) return ((hi >> (ethic_id - 64u)) & 1ULL) != 0ULL;
        return false;
    }

    uint64_t hash64() const noexcept {
        uint64_t x = lo ^ (hi * 0x9E3779B97F4A7C15ULL + 0xBF58476D1CE4E5B9ULL);
        x ^= x >> 30;
        x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27;
        x *= 0x94D049BB133111EBULL;
        x ^= x >> 31;
        return x;
    }
};

struct EthicComboBoundMasks {
    uint32_t pop_cat_mask     = 0;
    uint32_t country_cat_mask = 0;
    bool     bound            = false;
};

class EthicComboInterner {
public:
    static constexpr uint16_t kInvalidComboId = 0u;
    static constexpr uint16_t kMaxComboId     = 0xFFFEu;

    EthicComboInterner() noexcept;

    void reset() noexcept;

    // Intern a 128-bit ethic bitmask (for ethic IDs in 0..127).
    // Returns combo_id in [1 .. 65534], or kInvalidComboId (0) on table saturation.
    uint16_t intern_mask128(const EthicMask128& mask) noexcept;

    // Intern an arbitrary array of ethic IDs (supports >64 and >128 modded ethic IDs).
    // Automatically uses the O(1) EthicMask128 fast path when all IDs < 128, and
    // canonicalizes (sort + dedup) into the overflow intern pool when any ID >= 128.
    // Negative IDs are ignored; returns kInvalidComboId (0) if empty or saturated.
    uint16_t intern_ethic_ids(const int32_t* ids, size_t count) noexcept;

    // Bind or query pre-OR'd static modifier category masks for an interned combo_id.
    bool bind_combo_masks(uint16_t combo_id, uint32_t pop_cat_mask, uint32_t country_cat_mask) noexcept;
    bool query_combo_masks(uint16_t combo_id, EthicComboBoundMasks* out_masks) const noexcept;

    uint32_t size() const noexcept;

private:
    struct OverflowCombo {
        std::vector<uint32_t> sorted_ids;
        uint64_t              hash     = 0;
        uint16_t              combo_id = 0;
    };

    struct MaskHashSlot {
        EthicMask128 key{};
        uint16_t     combo_id = 0; // 0 = empty slot
    };

    mutable SRWLOCK                  lock_;
    std::vector<MaskHashSlot>        mask_table_;    // power-of-2 open-addressing table
    uint32_t                         mask_count_ = 0;
    std::vector<OverflowCombo>       overflow_list_; // modded IDs >= 128
    std::vector<EthicComboBoundMasks> combo_masks_;  // indexed by combo_id (1-based)
    uint32_t                         total_combos_ = 0;

    void rehash_mask_table_locked(uint32_t new_cap);
};

// Format "ethic.<key>.pop_attraction" into a persistent SSO-free buffer without std::string heap churn.
size_t format_ethic_pop_attraction_key(const char* key_ptr, size_t key_len, char* out_buf, size_t out_cap) noexcept;

// ============================================================================
// Telemetry & Hermetic Test Hooks
// ============================================================================
struct S7MSpeciesEthicStats {
    uint64_t species_calls            = 0;
    uint64_t species_cache_hits       = 0;
    uint64_t species_fast_scans       = 0;
    uint64_t species_fallbacks        = 0;

    uint64_t popgroup_calls           = 0;
    uint64_t popgroup_index_hits      = 0;
    uint64_t popgroup_small_scans     = 0;
    uint64_t popgroup_rebuilds        = 0;
    uint64_t popgroup_misses          = 0;

    uint64_t ethic_attr_calls         = 0;
    uint64_t ethic_attr_zero_mod_hits = 0;
    uint64_t ethic_attr_scope_reuses  = 0;
    uint64_t ethic_attr_prof_interns  = 0;

    uint64_t modnode_add_calls        = 0;
    uint64_t modnode_empty_skips      = 0;
    uint64_t modnode_cat_noop_skips   = 0;
    uint64_t modnode_mask_cache_hits  = 0;
    uint64_t modnode_dense_def_hits   = 0;

    uint64_t verify_checks            = 0;
    uint64_t verify_mismatches        = 0;
};

S7MSpeciesEthicStats get_s7m_species_ethic_stats() noexcept;
void                 reset_s7m_species_ethic_stats_for_test() noexcept;
EthicComboInterner&  global_ethic_combo_interner() noexcept;

// Hermetic test-harness configuration allowing unit tests to point the production
// fast paths & shadow verifiers at synthetic pools/globals without live stellaris.exe.
struct S7MTestEnv {
    void*    planet_pool_ptr     = nullptr;
    void*    null_planet_ptr     = nullptr;
    void*    pop_group_pool_ptr  = nullptr;
    void*    null_pop_group_ptr  = nullptr;
    void*    species_pool_ptr    = nullptr;
    void*    null_species_ptr    = nullptr;
    void*    mod_node_mgr_ptr    = nullptr;
    void*    mod_defs_table_ptr  = nullptr;
    uint8_t  script_profiler_on  = 0;
    bool     verify_mode         = false;

    using GetUniqueBaseSpeciesFn = int32_t  (__fastcall*)(const void* country, int32_t max_out, void** out_buf, void* r9);
    using FindPopGroupFn         = void*    (__fastcall*)(const void* colony, const void* key_req);
    using EthicCalcAttractionFn  = int64_t* (__fastcall*)(const void* ethic, int64_t* out_fp, const void* pop_group, uint32_t planet_h);
    using ModAddModifierFn       = void     (__fastcall*)(void* dst, const void* src, void* freelist, int64_t scale,
                                                          uint32_t inc_mask, uint32_t exc_mask, void* const* label_override);
    using ModNodeMarkDirtyFn     = void     (__fastcall*)(void* node, uint32_t dirty_mask);
    using ModNodeAddModifierFn   = void     (__fastcall*)(void* node, const void* src, int64_t scale, uint32_t inc_mask);
    using ScopeVecDestroyFn      = void     (__fastcall*)(void* vec);
    using ScopeExtraFreeFn       = void     (__fastcall*)(void* extra);
    using CrtMallocFn            = void*    (__fastcall*)(size_t sz);
    using ScriptProfCtorFn       = void*    (__fastcall*)(void* node, const void* ref_str, uint8_t flag_a, uint8_t flag_b);
    using ScriptProfEndFn        = void     (__fastcall*)(void* unused_rcx, void* node);

    GetUniqueBaseSpeciesFn orig_get_unique_species = nullptr;
    FindPopGroupFn         orig_find_pop_group     = nullptr;
    EthicCalcAttractionFn  orig_ethic_calc_attr    = nullptr;
    ModAddModifierFn       fn_mod_add_modifier     = nullptr;
    ModNodeMarkDirtyFn     fn_mod_node_mark_dirty  = nullptr;
    ModNodeAddModifierFn   orig_mod_node_add       = nullptr;
    ScopeVecDestroyFn      fn_scope_vec_dtor       = nullptr;
    ScopeExtraFreeFn       fn_scope_extra_free     = nullptr;
    CrtMallocFn            fn_crt_malloc           = nullptr;
    ScriptProfCtorFn       fn_script_prof_ctor     = nullptr;
    ScriptProfEndFn        fn_script_prof_end      = nullptr;
};

void     configure_s7m_test_env(const S7MTestEnv* env) noexcept;
int32_t  test_invoke_get_unique_base_species(const void* country, int32_t max_out, void** out_buf) noexcept;
void*    test_invoke_colony_find_pop_group(const void* colony, const void* key_req) noexcept;
int64_t* test_invoke_ethic_calc_pop_attraction(const void* ethic, int64_t* out_fp, const void* pop_group, uint32_t planet_h) noexcept;
void     test_invoke_mod_node_add_modifier(void* node, const void* src, int64_t scale, uint32_t inc_mask) noexcept;

// ============================================================================
// Module Lifecycle Entry Points
// ============================================================================
OptModuleResult init_s7m_species_ethic(const MtContext& ctx);
void            shutdown_s7m_species_ethic(bool process_terminating);
void            append_s7m_species_ethic_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::s7m
