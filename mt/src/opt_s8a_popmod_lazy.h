#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::s8 {

// ============================================================================
// Stage 8A Sub-Module: Demand-Driven Lazy CPopGroup UI Tooltip Provenance
// (m_Children) + Leaf-Destination AddChildNode Fast-Skips
// ============================================================================
// Audited against Stellaris v4.6.2 "Corona Borealis" (9281), TimeDateStamp
// 0x6b12a621, SizeOfImage 0x03a68000, ImageBase 0x140000000.
//
// Motivation (X-Ray DailyUpdate profiling on late-game saves):
//   Main thread stalls 18.3% at the CModifierNodeManager::Update barrier
//   (0x0033d380 -> 0x01d114e1) while 12 worker threads spend 30%-40% of active
//   CPU inside 0x003a16c7 -> 0x00740700 (CPopGroup::RebuildModifierNode:
//   54.57M ClearAndRelease + 9.82M CModifier::Clone calls per 90 game-days).
//
//   Every CModifier (256B) carries two representations:
//     1. Flat simulation arrays m_Ids (+0x10, size +0x1c) and m_Vals (+0x38,
//        size +0x44) — the ONLY fields read by ModifierValueLookup (0x002d4bc0)
//        and all simulation math.
//     2. UI tooltip provenance tree m_Children (+0x88, data +0x90, size +0x9c),
//        populated by CModifier::AddModifier (0x002ca070 @ 0x002ca131) ONLY
//        when [mod + 0xa8] > 0 (m_nTrackDepth, default 1), and read ONLY by
//        UI tooltip breakdown formatters.
//
// Exhaustive 37.7 MB .text + 9-vtable CModifier::m_Children Reader Audit:
//   Every reader of CModifier::m_Children (+0x88/+0x90/+0x9c on CModifier* or
//   +0xd8/+0xe0/+0xec on CModifierNode*) across Stellaris v4.6.2 .text:
//     - S8A2 (0x002d6940): CModifier::GetTooltip (base vfn[9], called by
//       0x00405030 vfn[20] and derived vfn[9,16..19]; formats flat m_Vals,
//       hooked for full tooltip entry coverage).
//     - S8A3 (0x00344df0): CModifier::GetSingleModBreakdownTooltip (outer
//       wrapper of 0x0034fe30, 233 UI callers incl. CPopGroup 0x007444a0).
//     - S8A4 (0x00344a40): CModifier::GetEntryBreakdownTooltip (recursive
//       m_Children walker called from 0x002db6e0).
//     - S8A5 (0x0049e3c0): CModifier::FormatFilteredBreakdownTooltip (outer
//       wrapper of 0x0049ee30, 66 UI callers incl. CPopGroup 0x007439f0,
//       0x00745b20, 0x007462b0).
//     - S8A6 (0x018546c0): CEconomicUnit mult modifier breakdown (r9 = mod,
//       called from 0x01850080 only when UI tooltip_ctx != nullptr).
//     - S8A7 (0x01854ad0): CEconomicUnit add2 modifier breakdown ([rsp+0x28]
//       = mod, called from 0x01850240 only when UI tooltip_ctx != nullptr).
//     - S8A8 (0x01854ec0): CEconomicUnit add1 modifier breakdown ([rsp+0x28]
//       = mod, called from 0x0184ff60 only when UI tooltip_ctx != nullptr).
//   (Note: 0x00944260 reads country Naval/Starbase Cap [country + 0x3670],
//    never a CPopGroup; 0x00741b94/0x007420f2 read CPlanet timed modifier
//    arrays [planet + 0x688 / +0x5d0], never a CPopGroup.)
//
// Safety & Determinism Invariants:
//   1. [mod + 0xa8] == 1 at rest: S8A1 temporarily sets [mod + 0xa8] = 0
//      around orig_0x00740700(pg, node) and restores [mod + 0xa8] = 1 before
//      returning, keeping savegame serialization (0x002d7ba0) 100% identical.
//   2. Zero invalid pointer dereferences (never touches mod - 0x68 blindly):
//      Tooltip readers query a lock-free flat hash map (mod_addr -> slot_idx)
//      and verify CEntityPool<CPopGroup> (0x0335a1d0, sentinel 0x03358888)
//      confirming slot_ptr + 0x68 == mod and [slot_ptr + 0x10] == pg_handle.
//   3. All-or-nothing reader gating: S8A1 elision is only activated when all
//      7 tooltip reader detours (S8A2..S8A8) install cleanly.
//   4. Multiplayer OOS-proof materialization: Under node's exclusive SRWLOCK
//      (node + 0x110, matching EnsureUpdated 0x002d26e0), materialization
//      snapshots pre-rebuild m_Ids/m_Vals, clears mod via vfn[13] (0x00403a70),
//      runs orig_0x00740700 with [mod + 0xa8] = 1, and preserves bit-identical
//      simulation m_Ids/m_Vals.
//   5. Leaf-destination fast-skips on S8A9 (0x0074de30 AddStaticModNode) and
//      unit-scale / zero-mask fast-paths on S8A10 (0x006ee240 AddScaledChild).
//   6. Zero shared global atomic RFO on hot paths (fast Win64 TEB TLS stats).
// ============================================================================

namespace s8a_rva {

// Exclusive Stage 8A Detour Sites (10 .pdata ENTRY sites, 0 overlaps)
inline constexpr uint32_t kS8aRebuildPopGroupMod   = 0x00740700u; // S8A1: CPopGroup::RebuildModifierNode
inline constexpr uint32_t kS8aModGetTooltip        = 0x002d6940u; // S8A2: CModifier::GetTooltip
inline constexpr uint32_t kS8aModSingleBreakdown   = 0x00344df0u; // S8A3: CModifier::GetSingleModBreakdownTooltip
inline constexpr uint32_t kS8aModEntryBreakdown    = 0x00344a40u; // S8A4: CModifier::GetEntryBreakdownTooltip
inline constexpr uint32_t kS8aModFilteredBreakdown = 0x0049e3c0u; // S8A5: CModifier::FormatFilteredBreakdownTooltip
inline constexpr uint32_t kS8aEconTooltipMult      = 0x018546c0u; // S8A6: CEconomicUnit mult provenance breakdown
inline constexpr uint32_t kS8aEconTooltipAdd2      = 0x01854ad0u; // S8A7: CEconomicUnit add2 provenance breakdown
inline constexpr uint32_t kS8aEconTooltipAdd1      = 0x01854ec0u; // S8A8: CEconomicUnit add1 provenance breakdown
inline constexpr uint32_t kS8aAddStaticModNode     = 0x0074de30u; // S8A9: CModifierNode::AddStaticModifier
inline constexpr uint32_t kS8aAddScaledChildEntry  = 0x006ee240u; // S8A10: CModifier::AddScaledChildEntry

// Read-only internal Stellaris call targets & .data globals (NEVER hooked here)
inline constexpr uint32_t kS8aModAddModifier       = 0x002ca070u; // CModifier::AddModifier (routes via S5D1 if active)
inline constexpr uint32_t kS8aModNodeMarkDirty     = 0x002d2d30u; // CModifierNode::MarkDirtyChildren
inline constexpr uint32_t kS8aModDefsTablePtr      = 0x02a42d50u; // CModifierDef* table base pointer
inline constexpr uint32_t kS8aModNodeManagerPtr    = 0x03359b78u; // CModifierNodeManager* singleton pointer
inline constexpr uint32_t kS8aPopGroupNullPtr      = 0x03358888u; // CPopGroup* null sentinel global
inline constexpr uint32_t kS8aPopGroupPoolPtr      = 0x0335a1d0u; // CEntityPool<CPopGroup>* global

// Audited struct offsets (Stellaris v4.6.2)
inline constexpr size_t   kPopGroupHandleOff       = 0x10u;       // uint32_t handle (low 24b = slot, high 8b = gen)
inline constexpr size_t   kPopGroupModNodeOff      = 0x18u;       // embedded CModifierNode (size 0x168)
inline constexpr size_t   kPopGroupModOff          = 0x68u;       // embedded CModifier (pg + 0x18 + 0x50)
inline constexpr size_t   kPopGroupFlagsOff        = 0x188u;      // bit 0 = inactive/dead flag

inline constexpr size_t   kModNodeModOff           = 0x50u;       // embedded CModifier inside CModifierNode
inline constexpr size_t   kModNodeCatMaskOff       = 0xfcu;       // node->m_Modifier.m_CategoryMask (0x50 + 0xac)
inline constexpr size_t   kModNodeDirtyOff         = 0x108u;      // uint8_t m_bDirty
inline constexpr size_t   kModNodeSrwLockOff       = 0x110u;      // SRWLOCK (8 bytes, locked by EnsureUpdated 0x002d26e0)
inline constexpr size_t   kModNodeChildLockOff     = 0x124u;      // uint32_t spinlock/state for child CHashSet
inline constexpr size_t   kModNodeChildCountOff    = 0x138u;      // uint32_t child count in CHashSet (+0x128 + 0x10)
inline constexpr size_t   kModNodeFreelistOff      = 0x150u;      // CModifierFreelist (head +0x150, tail +0x158, tls +0x160)

inline constexpr size_t   kModIdsDataOff           = 0x10u;       // int32_t* m_Ids.data
inline constexpr size_t   kModIdsCapOff            = 0x18u;       // int32_t  m_Ids.cap
inline constexpr size_t   kModIdsSizeOff           = 0x1cu;       // int32_t  m_Ids.size
inline constexpr size_t   kModValsDataOff          = 0x38u;       // ModVal16* m_Vals.data
inline constexpr size_t   kModValsCapOff           = 0x40u;       // int32_t   m_Vals.cap
inline constexpr size_t   kModValsSizeOff          = 0x44u;       // int32_t   m_Vals.size
inline constexpr size_t   kModChildrenDataOff      = 0x90u;       // ModChild32* m_Children.data
inline constexpr size_t   kModChildrenSizeOff      = 0x9cu;       // int32_t     m_Children.size
inline constexpr size_t   kModTrackDepthOff        = 0xa8u;       // int32_t     m_nTrackDepth (default 1)
inline constexpr size_t   kModClearVfnIndex        = 13u;         // vtable[13] (+0x68) = CModifier::Clear (0x00403a70)

inline constexpr size_t   kStaticModEmbeddedModOff = 0x78u;       // embedded CModifier inside CStaticModifier
inline constexpr size_t   kStaticModIdsDataOff     = 0x88u;       // 0x78 + 0x10
inline constexpr size_t   kStaticModIdsSizeOff     = 0x94u;       // 0x78 + 0x1c

inline constexpr size_t   kModDefStride            = 0xb0u;       // 176 bytes per CModifierDef
inline constexpr size_t   kModDefCatMaskOff        = 0x9cu;       // uint32_t category bitmask inside CModifierDef
inline constexpr size_t   kModMgrTrackDirtyOff     = 0x988u;      // uint8_t CModifierNodeManager::m_bTrackDirtyOnAdd

inline constexpr size_t   kPoolSlotsPtrOff         = 0x18u;       // 16B slots array: { uint64_t meta, CPopGroup* ptr }
inline constexpr size_t   kPoolCapacityOff         = 0x20u;       // uint32_t capacity
inline constexpr size_t   kPoolMaxIdOff            = 0x24u;       // int32_t  max_id

inline constexpr int64_t  kFixedScaleUnit          = 100000LL;    // 0x186a0 (Clausewitz 5-decimal fixed-point 1.0)

} // namespace s8a_rva

struct S8aPopModLazyVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         expected_len;
    bool           is_code_patch;
};

struct S8aPopModLazyStatsSnapshot {
    bool     enabled                      = false;
    bool     installed                    = false;
    bool     lazy_active                  = false;
    bool     addnode_active               = false;
    bool     verify_enabled               = false;
    bool     fast_teb_tls                 = false;
    uint32_t hooks_ok                     = 0;
    uint32_t hooks_failed                 = 0;

    uint64_t rebuild_calls                = 0;
    uint64_t rebuild_elided               = 0;
    uint64_t rebuild_in_materialize       = 0;
    uint64_t rebuild_passthrough          = 0;

    uint64_t tooltip_queries              = 0;
    uint64_t tooltip_non_popgroup         = 0;
    uint64_t tooltip_already_materialized = 0;
    uint64_t tooltip_materialized         = 0;
    uint64_t tooltip_sim_restored         = 0;

    uint64_t add_static_calls             = 0;
    uint64_t add_static_leaf_skips        = 0;
    uint64_t add_static_zero_dirty_skips  = 0;
    uint64_t add_static_mark_dirty_calls  = 0;

    uint64_t add_scaled_calls             = 0;
    uint64_t add_scaled_zero_mask_skips   = 0;
    uint64_t add_scaled_unit_scale_hits   = 0;
    uint64_t add_scaled_zero_scale_hits   = 0;
    uint64_t add_scaled_full_mul_calls    = 0;

    uint64_t verify_checks                = 0;
    uint64_t verify_mismatches            = 0;
};

// Stage 8A Sub-Module Lifecycle & Telemetry Entry Points (called by opt_s8_daily)
OptModuleResult init_s8a_popmod_lazy(const MtContext& ctx);
void            shutdown_s8a_popmod_lazy(bool process_terminating);
void            append_s8a_popmod_lazy_json(char* buf, size_t buf_cap, size_t* pos);
size_t          get_s8a_popmod_lazy_verify_table(const S8aPopModLazyVerifyEntry** out_entries);
S8aPopModLazyStatsSnapshot get_s8a_popmod_lazy_stats() noexcept;

// ============================================================================
// Pure Math & Hermetic Unit-Test Harness Hooks (used by test_s8a_popmod_lazy)
// ============================================================================

int64_t  s8a_fixed_mul_100000_ref(int64_t a, int64_t b) noexcept;
int64_t  s8a_fixed_mul_100000_fast(int64_t a, int64_t b) noexcept;
uint32_t s8a_combine_dirty_cat_mask(uint32_t dst_cat, uint32_t src_or_cat, uint32_t inc_mask) noexcept;
uint32_t s8a_scan_mod_cat_mask(const int32_t* ids, int32_t count, const uint8_t* defs_base) noexcept;

struct S8aTestHarnessConfig {
    void*       popgroup_pool         = nullptr;
    void*       popgroup_null         = nullptr;
    void*       mod_node_mgr          = nullptr;
    const void* mod_defs_base         = nullptr;
    bool        verify_enabled        = false;
    bool        lazy_active           = true;
    bool        addnode_active        = true;
    DWORD       main_thread_id        = 0;

    void (__fastcall* fn_clear_mod)(void* mod, void* freelist) = nullptr;
    void (__fastcall* fn_mod_add_mod)(
        void* dst_mod, const void* src_mod, void* freelist,
        int64_t scale, uint32_t inc_mask, uint32_t exc_mask, const void* label_override) = nullptr;
    void (__fastcall* fn_mod_mark_dirty)(void* dst_node, uint32_t mask) = nullptr;

    void (__fastcall* orig_rebuild_popgroup_mod)(void* pg, void* node) = nullptr;
    uintptr_t (__fastcall* orig_mod_get_tooltip)(const void* mod, void* out_str, const void* fmt_opts) = nullptr;
    uintptr_t (__fastcall* orig_mod_single_breakdown)(
        const void* mod, void* out_str, int32_t mod_id, const void* ctx,
        uintptr_t a5, uintptr_t a6, uintptr_t a7) = nullptr;
    uintptr_t (__fastcall* orig_mod_entry_breakdown)(
        const void* mod, void* out_str, int32_t mod_id, int32_t scale,
        uintptr_t a5, uintptr_t a6) = nullptr;
    uintptr_t (__fastcall* orig_mod_filtered_breakdown)(
        const void* mod, int32_t mod_id, void* out_str, int64_t scale,
        uintptr_t a5, uintptr_t a6, uintptr_t a7) = nullptr;
    uintptr_t (__fastcall* orig_econ_tooltip_mult)(
        void* a1, void* a2, uintptr_t a3, const void* mod,
        uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8) = nullptr;
    uintptr_t (__fastcall* orig_econ_tooltip_add2)(
        void* a1, void* a2, void* a3, uintptr_t a4, const void* mod,
        uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9) = nullptr;
    uintptr_t (__fastcall* orig_econ_tooltip_add1)(
        void* a1, void* a2, void* a3, uintptr_t a4, const void* mod,
        uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9) = nullptr;
    void (__fastcall* orig_add_static_mod_node)(
        void* dst_node, const void* src_static_mod, int64_t scale, uint32_t inc_mask) = nullptr;
    void (__fastcall* orig_add_scaled_child_entry)(
        void* dst_mod, const void* child_entry, void* freelist, int64_t parent_scale, uint32_t inc_mask) = nullptr;
};

bool s8a_configure_test_harness(const S8aTestHarnessConfig& cfg) noexcept;
void s8a_reset_test_harness() noexcept;
bool s8a_is_popgroup_handle_elided_for_test(uint32_t pg_handle) noexcept;

// Direct production detour entry points exposed for hermetic & live-detour tests
void      __fastcall s8a_detour_rebuild_popgroup_mod(void* pg, void* node);
uintptr_t __fastcall s8a_detour_mod_get_tooltip(const void* mod, void* out_str, const void* fmt_opts);
uintptr_t __fastcall s8a_detour_mod_single_breakdown(
    const void* mod, void* out_str, int32_t mod_id, const void* ctx,
    uintptr_t a5, uintptr_t a6, uintptr_t a7);
uintptr_t __fastcall s8a_detour_mod_entry_breakdown(
    const void* mod, void* out_str, int32_t mod_id, int32_t scale,
    uintptr_t a5, uintptr_t a6);
uintptr_t __fastcall s8a_detour_mod_filtered_breakdown(
    const void* mod, int32_t mod_id, void* out_str, int64_t scale,
    uintptr_t a5, uintptr_t a6, uintptr_t a7);
uintptr_t __fastcall s8a_detour_econ_tooltip_mult(
    void* a1, void* a2, uintptr_t a3, const void* mod,
    uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8);
uintptr_t __fastcall s8a_detour_econ_tooltip_add2(
    void* a1, void* a2, void* a3, uintptr_t a4, const void* mod,
    uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9);
uintptr_t __fastcall s8a_detour_econ_tooltip_add1(
    void* a1, void* a2, void* a3, uintptr_t a4, const void* mod,
    uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9);
void      __fastcall s8a_detour_add_static_mod_node(
    void* dst_node, const void* src_static_mod, int64_t scale, uint32_t inc_mask);
void      __fastcall s8a_detour_add_scaled_child_entry(
    void* dst_mod, const void* child_entry, void* freelist, int64_t parent_scale, uint32_t inc_mask);

} // namespace mts::s8
