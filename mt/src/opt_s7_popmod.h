#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Stage 7D Module: CPopGroup Daily CModifier Block Allocator, Vtable
// Devirtualization & Category-Mask Memoization (MTS_OPT_S7_POPMOD)
// ============================================================================
// Audited against Stellaris v4.6.2 "Corona Borealis" (9281), TimeDateStamp
// 0x6b12a621, ImageBase 0x140000000.
//
// Targets the #2, #3, and #4 Worker Self hotspots across the entire game on
// late-game saves (Issue #7: 2380.07.09.sav, 9,853 pop_groups / 10M pops):
//
//   S7D1 (0x002d87c0, size=0xe2, 5.41% Worker Self — #2 overall):
//     CModifier::Clone(const CModifier* src, CModifierFreelist* fl)
//     - Multi-line L1 hardware prefetch of `next` (+0xc0, +0x00, +0x40) on
//       freelist pop from `fl->head` ([rdx]) or `fl->parent_tls->head` ([rdx+0x10])
//       to eliminate cold 256B heap-page pointer-chasing stalls across 12 workers.
//     - Inline AVX2 256-byte aligned zeroing + direct CModifier header init on
//       allocation misses (eliminating UCRT memset + 0x002d7e50 call + double writes).
//     - Fused inline unscaled CopyScaled(scale=100000) + devirtualized CRefString
//       label AddRef/Release + zero-call fast skip when src->children.size == 0
//       (99%+ of CStaticModifier clones) and devirtualized child Clone when > 0.
//
//   S7D2 (0x002d8ff0, size=0x9a, 3.86% Worker Self — #3 overall):
//     CModifierChildren::ClearAndRelease(CArray<ModChild32>* arr, CModifierFreelist* fl)
//     - Fuses Loop 1 (child_mod->vfn[11](child_mod, fl)) and Loop 2
//       (label != kEmptyStrObj -> label->vfn[0](label)) into a single cache-hot
//       pass with 2-ahead L1 prefetch on child_mod (+0x00 and +0xb8 refcount line).
//     - Devirtualizes pooled CModifier vfn[11] (0x002d7e00) and static no-op
//       vfn[11] (0x001726a0), skipping the 93% redundant recursive 0x002d8ff0
//       invocations on leaf child blocks ([child_mod + 0x9c] == 0), while falling
//       back cleanly to indirect `call [rax+0x58]` for any foreign/modded vtable
//       (Bug #1 cross-segment safety invariant).
//     - Devirtualizes standard CRefString/CLabel vfn[0] targets (0x001726a0 no-op,
//       0x00459cc0 inline atomic release, 0x0043c990 direct call) with full
//       indirect `call [rax]` fallback for unknown vtables.
//
//   S7D3 (0x006ebed0, size=0xa6, 2.61% Worker Self / 7.75% Worker Incl — #4 overall):
//     CModifierNode::AddChildNode body (chained .pdata entry at 0x006ebec0 + 0x10)
//     - Safe near-exec x64 prologue-aware thunk at 0x006ebed0 (verifying both the
//       16-byte 0x006ebec0 outer prologue and 12-byte 0x006ebed0 body signature).
//     - Leaf dst fast-skip: when dst has zero child CModifierNodes ([dst+0x138]==0
//       && [dst+0x124]==0, true for all CPopGroup CModifierNodes), both the
//       O(N) `imul 0xb0` category-mask gather scan AND `0x002d2d30` MarkDirtyChildren
//       are verified pure no-ops and skipped in O(1).
//     - Per-thread AVX2 bit-exact `ids[0..count)` snapshot memoization cache for
//       non-leaf dst nodes: caches OR'd category masks per `src_node` while
//       comparing every 32-bit modifier ID via AVX2 (`vpxor`+`vpor`+`vptest`) so
//       even in-place `[r14 + 0x60..0x6c]` mutations are detected with 100.000%
//       mathematical certainty (zero hash-collision risk, zero cross-thread locks).
//
//   Audited & Intentionally Untouched RVAs:
//     - 0x00f42cb0 (CCosmicStormManager::DailyUpdate): Full disassembly of
//       0x00f42cb0 -> 0x00ec8790 -> 0x01859e00 (CEffect::Execute) -> 0x0033d380
//       and exhaustive .text scan of `[mgr + 0x989]` (only touched at 0x0033d38e
//       and init/load toggle 0x01951887/0x01951aa6; no official RAII guard exists)
//       proved that 0x00ec9630 mutates system/planet storm modifiers immediately
//       before 0x01859f08 flushes CModifierNodeManager for 0x01859f80's
//       synchronized trigger evaluation (`vfn[+0x100]`). Coalescing `[mgr+0x989]`
//       across storms would evaluate synchronized storm triggers against stale
//       derived modifiers; left untouched to preserve 100% gameplay parity.
//     - 0x00740700 (CPopGroup::RebuildModifierNode, size=0x1b01): All hot inner
//       allocations/clones and parent-node merges route through S7D1/S7D2/S7D3.
//
// Env toggles:
//   MTS_OPT_S7_POPMOD=1          (master switch, default 1 / true)
//   MTS_OPT_S7_POPMOD_CLONE=1    (S7D1 0x002d87c0, default 1 when master on)
//   MTS_OPT_S7_POPMOD_RELEASE=1  (S7D2 0x002d8ff0, default 1 when master on)
//   MTS_OPT_S7_POPMOD_ADDNODE=1  (S7D3 0x006ebed0, default 1 when master on)
//   MTS_S7_POPMOD_VERIFY=1       (live shadow verification vs vanilla, default 0)
// ============================================================================

namespace s7_popmod_rva {

// Exclusive Stage 7D Detour Sites (3 sites, 0 overlap with all other modules)
inline constexpr uint32_t kModCloneBlock          = 0x002d87c0u; // S7D1 detour
inline constexpr uint32_t kModChildrenRelease     = 0x002d8ff0u; // S7D2 detour
inline constexpr uint32_t kModNodeAddChildBody    = 0x006ebed0u; // S7D3 detour (0x006ebec0 + 0x10)

// Enclosing outer entry of S7D3 (verified read-only before installing S7D3, NEVER hooked)
inline constexpr uint32_t kModNodeAddChildEntry   = 0x006ebec0u;

// Audited internal Stellaris functions & vtable targets (called/compared only, NEVER hooked)
inline constexpr uint32_t kVfnRet0Noop            = 0x001726a0u; // ret 0
inline constexpr uint32_t kVfnRetSelfNoop         = 0x001728c0u; // mov rax, rcx; ret
inline constexpr uint32_t kModReserveIds          = 0x0028d7f0u; // CArray<int32_t>::Reserve
inline constexpr uint32_t kModReserveVals         = 0x00295850u; // CArray<ModEntry16>::Reserve
inline constexpr uint32_t kModAddModifier         = 0x002ca070u; // CModifier::AddModifier (routes via S5D1 if active)
inline constexpr uint32_t kModNodeRegParentChild  = 0x002ca270u; // CModifierNode::RegisterParentChild
inline constexpr uint32_t kModNodeEnsureUpdated   = 0x002d26e0u; // CModifierNode::EnsureUpdated
inline constexpr uint32_t kModNodeMarkDirty       = 0x002d2d30u; // CModifierNode::MarkDirtyChildren
inline constexpr uint32_t kPooledModAddRef        = 0x002d7de0u; // lock xadd [rcx+0xb8], 1; mov rax, rcx; ret
inline constexpr uint32_t kPooledModRelease       = 0x002d7e00u; // pooled CModifier vfn[11] (+0x58)
inline constexpr uint32_t kModReserveChildren     = 0x002d8330u; // CArray<ModChild32>::Reserve
inline constexpr uint32_t kLabelReleaseStr        = 0x0043c990u; // CRefString label vfn[0] (with string buffer)
inline constexpr uint32_t kLabelAddRef            = 0x0043ca00u; // lock xadd [rcx+8], 1; mov rax, rcx; ret
inline constexpr uint32_t kLabelReleaseSimple64   = 0x00459cc0u; // simple 64B aligned label vfn[0]
inline constexpr uint32_t kAlignedDeleteSized     = 0x021ed138u; // operator delete(void*, size_t, align_val_t)
inline constexpr uint32_t kAlignedMallocWrap      = 0x021ed460u; // _aligned_malloc wrapper (routes via opt_allocator)

// Audited .rdata vtables & .data globals (Stellaris v4.6.2 0x6b12a621)
inline constexpr uint32_t kVtablePooledMod        = 0x025342b0u; // [mod + 0x00]
inline constexpr uint32_t kVtableModIdsArr        = 0x025343c8u; // [mod + 0x08]
inline constexpr uint32_t kVtableModValsArr       = 0x025343e8u; // [mod + 0x30]
inline constexpr uint32_t kVtableModChildrenArr   = 0x02534408u; // [mod + 0x88]
inline constexpr uint32_t kEmptyStrObj            = 0x02a357b0u; // global empty CRefString sentinel
inline constexpr uint32_t kModDefsTablePtr        = 0x02a42d50u; // CModifierDef* table base pointer
inline constexpr uint32_t kModNodeManagerPtr      = 0x03359b78u; // CModifierNodeManager* singleton pointer

// Audited struct constants & offsets
inline constexpr size_t   kModBlockAllocSize      = 0x100u;      // 256-byte pooled CModifier block
inline constexpr size_t   kModBlockAllocAlign     = 0x40u;       // 64-byte cache-line alignment
inline constexpr size_t   kModDefStride           = 0xb0u;       // 176 bytes per CModifierDef
inline constexpr size_t   kModDefCatOff           = 0x9cu;       // uint32_t category_mask in CModifierDef
inline constexpr size_t   kModMgrTrackDirtyOff    = 0x988u;      // uint8_t track_dirty flag in CModifierNodeManager
inline constexpr int64_t  kFixedPointOne          = 100000LL;

} // namespace s7_popmod_rva

struct S7PopModVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S7PopModStatsSnapshot {
    bool     enabled                       = false;
    bool     installed                     = false;
    uint32_t hooks_ok                      = 0;
    uint32_t hooks_failed                  = 0;
    bool     has_avx2                      = false;
    bool     verify_enabled                = false;

    // S7D1 (0x002d87c0): CModifier::Clone
    uint64_t clone_calls                   = 0;
    uint64_t clone_pop_local_fl            = 0;
    uint64_t clone_pop_parent_tls_fl       = 0;
    uint64_t clone_fresh_allocs            = 0;
    uint64_t clone_leaf_children_skips     = 0;
    uint64_t clone_with_children_runs      = 0;
    uint64_t clone_foreign_vtable_calls    = 0;

    // S7D2 (0x002d8ff0): CModifierChildren::ClearAndRelease
    uint64_t release_calls                 = 0;
    uint64_t release_empty_fast_skips      = 0;
    uint64_t release_children_processed    = 0;
    uint64_t release_pooled_recycled       = 0;
    uint64_t release_leaf_grandchild_skips = 0;
    uint64_t release_static_mod_noops      = 0;
    uint64_t release_foreign_mod_vcalls    = 0;
    uint64_t release_labels_devirt         = 0;
    uint64_t release_labels_foreign_vcalls = 0;

    // S7D3 (0x006ebed0): CModifierNode::AddChildNode
    uint64_t add_child_calls               = 0;
    uint64_t add_child_leaf_dst_skips      = 0;
    uint64_t add_child_mask_cache_hits     = 0;
    uint64_t add_child_mask_cache_misses   = 0;

    // Live shadow verification (MTS_S7_POPMOD_VERIFY=1)
    uint64_t verify_checks                 = 0;
    uint64_t verify_mismatches             = 0;
};

// ============================================================================
// Pure Core Data Layouts & Algorithms (shared with mt/test/test_s7_popmod.cpp)
// ============================================================================

struct S7ModEntry16 {
    int64_t  val;
    int32_t  id;
    uint32_t pad;
};
static_assert(sizeof(S7ModEntry16) == 16, "S7ModEntry16 must be 16 bytes");

struct S7ModChild32 {
    void*    mod;
    int64_t  scale;
    void*    label;
    uint32_t mask;
    uint8_t  flag;
    uint8_t  pad[3];
};
static_assert(sizeof(S7ModChild32) == 32, "S7ModChild32 must be 32 bytes");

struct S7ModFreelist {
    uint8_t*       head;       // +0x00
    uint8_t*       tail;       // +0x08
    S7ModFreelist* parent_tls; // +0x10
};
static_assert(sizeof(S7ModFreelist) == 24, "S7ModFreelist must be 24 bytes");

bool     s7_popmod_cpu_supports_avx2() noexcept;
void     s7_zero_block_256(void* dst_64b_aligned, bool use_avx2) noexcept;
bool     s7_ids_equal_exact(const int32_t* a, const int32_t* b, int32_t count, bool use_avx2) noexcept;
uint32_t s7_scan_mod_cat_mask_vanilla(const int32_t* ids, int32_t count, const uint8_t* defs_base) noexcept;
uint32_t s7_lookup_or_compute_cat_mask(
    const void*    src_node,
    const int32_t* ids,
    int32_t        count,
    const uint8_t* defs_base,
    bool           use_avx2,
    bool*          out_cache_hit) noexcept;
void     s7_reset_thread_cat_mask_cache() noexcept;
uint32_t s7_combine_dirty_cat_mask(uint32_t dst_node_cat, uint32_t src_or_cat, uint32_t inc_mask) noexcept;

// Self-contained machine-code near-exec thunk builder for 0x006ebed0 (+0x10 body entry).
// Exposed for direct ABI, non-volatile register preservation, and fast/fallback unit testing.
using S7AddChildBodyHandlerFn = uint8_t (__fastcall*)(void* dst_node, void* src_node, int64_t scale, uint32_t inc_mask);
bool s7_emit_add_child_body_thunk(
    uint8_t*                out_code_82b,
    S7AddChildBodyHandlerFn handler_fn,
    void* const*            orig_trampoline_slot) noexcept;

// Mockable host table allowing full end-to-end synthetic & multi-threaded execution of
// S7D1 (Clone) and S7D2 (ClearAndRelease) in unit tests without stellaris.exe mapped.
struct S7MockModHost {
    uintptr_t vtable_pooled_mod       = 0;
    uintptr_t vtable_ids_arr          = 0;
    uintptr_t vtable_vals_arr         = 0;
    uintptr_t vtable_children_arr     = 0;
    void*     empty_str_obj           = nullptr;
    const uint8_t* defs_table_base    = nullptr;

    void*     va_vfn_ret0             = nullptr;
    void*     va_vfn_ret_self         = nullptr;
    void*     va_pooled_mod_addref    = nullptr;
    void*     va_pooled_mod_release   = nullptr;
    void*     va_mod_clone_entry      = nullptr;
    void*     va_label_addref         = nullptr;
    void*     va_label_rel_simple64   = nullptr;
    void*     va_label_rel_str        = nullptr;

    void*     (__fastcall* fn_aligned_malloc)(size_t sz, size_t al)               = nullptr;
    void      (__fastcall* fn_aligned_delete)(void* ptr, size_t sz, size_t al)    = nullptr;
    void      (__fastcall* fn_reserve_ids)(void* arr, int32_t cap)                = nullptr;
    void      (__fastcall* fn_reserve_vals)(void* arr, int32_t cap)               = nullptr;
    void      (__fastcall* fn_reserve_children)(void* arr, int32_t cap)           = nullptr;
    bool      use_avx2                = false;
};

void* s7_clone_modifier_with_host(const S7MockModHost& host, const void* src_ptr, S7ModFreelist* fl) noexcept;
void  s7_release_children_with_host(const S7MockModHost& host, void* children_arr_ptr, S7ModFreelist* fl) noexcept;

// Verify-table & stats accessors
size_t                 get_s7_popmod_verify_table(const S7PopModVerifyEntry** out_entries);
S7PopModStatsSnapshot  get_opt_s7_popmod_stats();

// Standard Stage 7D MtModule Entry Points
OptModuleResult init_opt_s7_popmod(const MtContext& ctx);
void            shutdown_opt_s7_popmod(bool process_terminating);
void            append_opt_s7_popmod_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
