#pragma once
// ============================================================================
// Stage M3A: macOS arm64 Stage 8A Lazy Pop-Modifier Tree &
//            4x2 Unrolled ARM NEON CModifier / CModifierNode Kernels
// Target:    Stellaris v4.6.2 ("9281") Mach-O arm64
//            LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2
// ============================================================================

#include "mac_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::mac {

MacModuleStatus init_opt_mac_popmod(const MacContext& ctx);
void shutdown_opt_mac_popmod();

namespace popmod {

// ----------------------------------------------------------------------------
// Disassembly-verified arm64 struct constants (Itanium C++ ABI / libc++)
// ----------------------------------------------------------------------------
inline constexpr int64_t  kFixedScale               = 100000LL;     // 0x186A0
inline constexpr int64_t  kFixedSafeMax             = 3037000499LL; // 0xB504F333
inline constexpr int32_t  kShipDefaultMultModId     = 0x25F;        // 607

// CModifierDef / CModifierType (stride 0x98 = 152 B on arm64 vs 0xB0 on Win64)
inline constexpr size_t   kModDefStride             = 0x98u;
inline constexpr size_t   kModDefCatMaskOff         = 0x84u;
inline constexpr size_t   kModDefFlagsOff           = 0x90u;
inline constexpr uint32_t kModDefClamp0To1Flag      = 0x20u;
inline constexpr uint32_t kModDefUsedFlag           = 0x20000000u;

// CShipSize Robin-Hood mult-modifier hash table ([ship_size + 0x9C8..0x9D8])
inline constexpr size_t   kShipMultBucketsOff       = 0x9C8u;
inline constexpr size_t   kShipMultMaskOff          = 0x9D4u;
inline constexpr size_t   kShipMultMaxPslOff        = 0x9D8u;
inline constexpr size_t   kShipMultBucketStride     = 12u; // {uint8 psl, pad[3], int32 key, int32 val}

// CModifier / CPdxRefCountedModifier<CModifier> (0xC0 = 192 B block on arm64)
inline constexpr size_t   kModIdsVtblOff            = 0x08u;
inline constexpr size_t   kModIdsDataOff            = 0x10u;
inline constexpr size_t   kModIdsCapOff             = 0x18u;
inline constexpr size_t   kModIdsSizeOff            = 0x1Cu;
inline constexpr size_t   kModIdsSboOff             = 0x20u;

inline constexpr size_t   kModValsVtblOff           = 0x30u;
inline constexpr size_t   kModValsDataOff           = 0x38u;
inline constexpr size_t   kModValsCapOff            = 0x40u;
inline constexpr size_t   kModValsSizeOff           = 0x44u;
inline constexpr size_t   kModValsSboOff            = 0x48u;

inline constexpr size_t   kModChildrenVtblOff       = 0x88u;
inline constexpr size_t   kModChildrenDataOff       = 0x90u;
inline constexpr size_t   kModChildrenCapOff        = 0x98u;
inline constexpr size_t   kModChildrenSizeOff       = 0x9Cu;

inline constexpr size_t   kModNamePtrOff            = 0xA0u;
inline constexpr size_t   kModTrackDepthOff         = 0xA8u;
inline constexpr size_t   kModCategoryMaskOff       = 0xACu;
inline constexpr size_t   kModActiveFlagOff         = 0xB0u;
inline constexpr size_t   kPooledModRefCountOff     = 0xB4u; // Itanium tail-packed (+0xB8 on Win64)
inline constexpr size_t   kPooledModNextOff         = 0xB8u; // Itanium tail-packed (+0xC0 on Win64)

// Itanium C++ ABI CModifier vtable indices (+1 shift vs MSVC due to D1/D0 dtors)
inline constexpr size_t   kModVfnIsEmpty            = 9u;    // +0x48 (0x00079690)
inline constexpr size_t   kModVfnClone              = 11u;   // +0x58 (0x000796A0 / 0x0007A1C0)
inline constexpr size_t   kModVfnRelease            = 12u;   // +0x60 (0x000797EC / 0x0007A1D0)
inline constexpr size_t   kModVfnClear              = 14u;   // +0x70 (0x00A829D0)
inline constexpr size_t   kModVfnReserve            = 15u;   // +0x78 (0x00A82A84)

// CModifierNode (size 0x180 on arm64)
inline constexpr size_t   kModNodeIdOff             = 0x08u;
inline constexpr size_t   kModNodeOwnerCbOff        = 0x28u;
inline constexpr size_t   kModNodeModOff            = 0x30u; // embedded CModifier
inline constexpr size_t   kModNodeIdsDataOff        = 0x40u; // 0x30 + 0x10
inline constexpr size_t   kModNodeIdsSizeOff        = 0x4Cu; // 0x30 + 0x1C
inline constexpr size_t   kModNodeCatMaskOff        = 0xDCu; // 0x30 + 0xAC
inline constexpr size_t   kModNodeDirtyByteOff      = 0xE8u;
inline constexpr size_t   kModNodeMutexOff          = 0xF0u; // pthread_mutex_t
inline constexpr size_t   kModNodeChildSpinLockOff  = 0x140u;
inline constexpr size_t   kModNodeChildBucketsOff   = 0x148u;
inline constexpr size_t   kModNodeChildCountOff     = 0x150u;
inline constexpr size_t   kModNodeFreelistOff       = 0x168u; // {head +0x168, tail +0x170, tls +0x178}

// CModifierNodeManager
inline constexpr size_t   kModMgrAnyDirtyOff        = 0x941u;
inline constexpr size_t   kModMgrTrackDirtyOff      = 0x968u; // +0x988 on Win64

// CPopGroup & CEntityPool<CPopGroup>
inline constexpr size_t   kEntityPoolSlotsOff       = 0x18u;
inline constexpr size_t   kEntityPoolCapOff         = 0x20u;
inline constexpr size_t   kEntityPoolMaxIdOff       = 0x24u;
inline constexpr size_t   kPopGroupHandleOff        = 0x10u;
inline constexpr size_t   kPopGroupModNodeOff       = 0x18u;
inline constexpr size_t   kPopGroupModOff           = 0x48u; // 0x18 + 0x30 (+0x68 on Win64)
inline constexpr size_t   kPopGroupFlagsOff         = 0x1A0u; // bit 0 = dead/inactive (+0x188 on Win64)

// Number of all-or-nothing m_Children breakdown/tooltip reader hooks
inline constexpr size_t   kNumTooltipReaderHooks    = 12u;

// ----------------------------------------------------------------------------
// Aggregated Telemetry Snapshot
// ----------------------------------------------------------------------------
struct MacPopmodStatsSnapshot {
    uint64_t dual_lookup_calls        = 0;
    uint64_t single_lookup_calls      = 0;
    uint64_t add_entry_unscaled_calls = 0;
    uint64_t add_entry_scaled_calls   = 0;
    uint64_t add_entry_hits           = 0;
    uint64_t add_entry_inline_appends = 0;
    uint64_t add_entry_growth_fallbacks = 0;
    uint64_t add_mod_calls            = 0;
    uint64_t add_mod_fast_notrack     = 0;
    uint64_t copy_scaled_calls        = 0;
    uint64_t copy_scaled_neon_bulk    = 0;
    uint64_t clear_calls              = 0;
    uint64_t clear_devirt_noops       = 0;
    uint64_t clear_devirt_pooled      = 0;
    uint64_t add_child_node_calls     = 0;
    uint64_t add_child_leaf_skips     = 0;
    uint64_t add_scaled_child_calls   = 0;
    uint64_t add_scaled_leaf_skips    = 0;
    uint64_t lazy_rebuilds_elided     = 0;
    uint64_t lazy_rebuilds_fallback   = 0;
    uint64_t lazy_tooltip_materializations = 0;
    uint64_t lazy_sim_restores        = 0;
    uint64_t verify_checks            = 0;
    uint64_t verify_mismatches        = 0;
};

// ----------------------------------------------------------------------------
// Pure Kernels & Hermetic Test Harness Hooks
// ----------------------------------------------------------------------------
uint32_t fnv1a_u32_le(uint32_t x) noexcept;
int64_t  cfixed_mul_100000(int64_t a, int64_t b) noexcept;
int64_t  cfixed_clamp_0_100000_if(int64_t val, uint8_t def_flags_low_byte) noexcept;

int32_t  neon_find_id_4x2(const int32_t* ids, int32_t count, int32_t target_id) noexcept;
void     neon_find_dual_id_4x2(
    const int32_t* ids,
    int32_t count,
    int32_t id_a,
    int32_t id_b,
    int32_t* out_idx_a,
    int32_t* out_idx_b) noexcept;

int32_t  ship_lookup_mult_mod_id(const void* ship_size, int32_t mod_id) noexcept;
int64_t  eval_ship_mod_dual_lookup_neon(
    const void* ship_size,
    const void* mod,
    int32_t mod_id,
    const uint8_t* mod_defs_base) noexcept;
int64_t  eval_mod_value_lookup_neon(
    const void* mod,
    int32_t mod_id,
    const uint8_t* mod_defs_base) noexcept;

// Hermetic test configuration for testing detours & Stage 8A lazy materialization
// without Stellaris.app loaded in process.
struct MacPopmodHermeticConfig {
    uint8_t*    mod_defs_base            = nullptr;
    uint8_t*    mod_node_mgr             = nullptr;
    uint8_t*    popgroup_pool            = nullptr;
    const void* popgroup_null_sentinel   = nullptr;
    const void* empty_ref_string         = nullptr;
    void*       fn_base_is_empty         = nullptr;
    void*       fn_noop_release          = nullptr;
    void*       fn_pooled_release        = nullptr;
    void        (*fn_ensure_updated)(void* node)                      = nullptr;
    void        (*fn_mark_dirty)(void* node, uint32_t mask)           = nullptr;
    void        (*fn_register_child_link)(void* dst_node, void* src)  = nullptr;
    void        (*fn_mutex_lock)(void* mutex_ptr)                     = nullptr;
    void        (*fn_mutex_unlock)(void* mutex_ptr)                   = nullptr;
    void        (*orig_rebuild_popgroup)(void* pg, void* node)        = nullptr;
    int64_t     (*orig_ship_dual_lookup)(const void*, const void*, int32_t) = nullptr;
    int64_t     (*orig_mod_value_lookup)(const void*, int32_t)        = nullptr;
    void        (*orig_add_entry_unscaled)(void*, const void*)        = nullptr;
    void        (*orig_add_entry_scaled)(void*, const void*, int64_t) = nullptr;
    void        (*orig_add_modifier)(void*, const void*, void*, int64_t, uint32_t, uint32_t, const void*) = nullptr;
    void        (*orig_copy_scaled)(void*, const void*, int64_t, uint32_t, uint32_t) = nullptr;
    void        (*orig_mod_clear)(void*, void*)                       = nullptr;
    void*       orig_tooltip_readers[kNumTooltipReaderHooks]          = {};
    bool        enable_verify                                         = false;
};

bool init_hermetic_test_mode(const MacPopmodHermeticConfig& cfg) noexcept;
void shutdown_hermetic_test_mode() noexcept;
bool is_slot_currently_elided(uint32_t slot_idx) noexcept;
MacPopmodStatsSnapshot get_stats_snapshot() noexcept;
void reset_stats() noexcept;

// Direct access to detours & naked AAPCS64 tooltip thunks for unit tests
int64_t detour_ship_mod_dual_lookup(const void* ship_size, const void* mod, int32_t mod_id) noexcept;
int64_t detour_mod_value_lookup(const void* mod, int32_t mod_id) noexcept;
void    detour_add_entry_unscaled(void* dst_mod, const void* entry16) noexcept;
void    detour_add_entry_scaled(void* dst_mod, const void* entry16, int64_t scale) noexcept;
void    detour_add_modifier(
    void* dst_mod,
    const void* src_mod,
    void* freelist,
    int64_t scale,
    uint32_t inc_mask,
    uint32_t exc_mask,
    const void* label_override) noexcept;
void    detour_copy_scaled(
    void* dst_mod,
    const void* src_mod,
    int64_t scale,
    uint32_t inc_mask,
    uint32_t exc_mask) noexcept;
void    detour_mod_clear(void* mod, void* freelist) noexcept;
void    detour_add_child_node(void* dst_node, void* src_node, int64_t scale, uint32_t inc_mask) noexcept;
void    detour_add_scaled_child_entry(
    void* dst_node,
    const void* child_entry,
    int64_t parent_scale,
    uint32_t inc_mask) noexcept;
void    detour_rebuild_popgroup_mod(void* pg, void* node) noexcept;

// Returns the naked AAPCS64 (X8 sret + X0..X7 + Q0..Q7 + stack preserving) thunk for slot [0..11]
void*   get_tooltip_reader_thunk(size_t slot_idx) noexcept;

} // namespace popmod
} // namespace mts::mac
