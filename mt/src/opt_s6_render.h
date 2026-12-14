#pragma once

#include "mt_module.h"

#include <atomic>
#include <cstdint>
#include <vector>

namespace mts {

// ============================================================================
// Stage 6 + Stage 6.5 Render Pipeline & Interactive Smoothness Module
// (MTS_OPT_S6_RENDER)
// Target binary: Stellaris Corona Borealis v4.6.2 (9281), ImageBase 0x140000000
//
// Strictly visual/UI/input pipeline optimizations — ZERO simulation state mutations:
//   S6R1 / S6R1v3 (MTS_OPT_S6_RENDER_GUI + MTS_OPT_S6_RENDER_GUITREE):
//     CGuiGraphics::CollectRenderObjects (0x01dcbca0) + 5 O(1) CGuiObject tree hooks
//     (0x01de8a30, 0x01de8b10, 0x01de8b90, 0x01de8bf0, 0x01de8c40):
//     Per-Parent Direct-Sibling Mirror: mirrors ONLY giant sibling containers (>=256 direct
//     children, never the churning HUD root &gui_gfx->0xc0) with inline zero-extra-pass
//     capture, O(1) 1-cache-line direct-parent invalidation (zero HUD-churn invalidations,
//     zero hidden-grandchild expansion), 8-thread parallel read-only visibility pre-scan
//     (80+ concurrent LFBs vs 1 serial linked-list chase), L1-only vis_mask skip on main
//     thread, re-entrancy epoch guard, devirtualized IsVisible/AreChildrenVisible/
//     ShouldRender/PreCollect, hoisted mouse transform, and inline PushBack.
//   S6R2a (MTS_OPT_S6_RENDER_CULLICONS):
//     CMapIconManager::CullIcons (0x0177b450) persistent scratch reuse (eliminates
//     per-frame 4MB alloc+zero+free), single-pass 5-group bucketing (skips all 1000+
//     grp==5 GalacticObjMapIcons in 1 call), 20B HotClusterBox L1-dense AABB overlap,
//     and skips proven no-op singleton ApplyCluster (0x01779f80) 4KB __chkstk calls.
//   S6R2b (MTS_OPT_S6_RENDER_MAPICONS):
//     CMapIconManager::Update (0x0177ab50) minimized skip (with instant 1-frame restore)
//     and optional stationary Galaxy-View fast-forward throttling when MTS_RENDER_FAST_HZ>=0.
//   S6R3 / S6R3b-v2 (MTS_OPT_S6_RENDER_INPUT):
//     CGui::HandleInput (0x01dcf320) minimized + idle-MidTickRender fast return, instant
//     event-driven native FPS wake on events->count > 0 (incl. WM_MOUSEWHEEL!), AND
//     8-thread parallel read-only pre-filter in 0x01dcf98e..0x01dcf9fb over 176k widgets
//     (96.3% hidden/disabled -> 8-10x faster interactive frames!).
//   S6R4 (MTS_OPT_S6_RENDER_DBLCLICK):
//     IAT hook on USER32.dll!GetDoubleClickTime (0x023fdfb8) caching for 5s via
//     1-cycle user-mode GetTickCount64().
//   S6R5 (MTS_OPT_S6_RENDER_PACE):
//     CApplication::UpdateOneFrame (0x01c0e8c0) + CInGameIdler::Render (0x00a3b140) +
//     zero-hook MidTick pre-gate callback registered into opt_s5_daily (0x00a44970) &
//     opt_scheduler (0x002e8390) eliminating 200k+ wasted MidTickRender entries; window-
//     scoped 16ms-throttled input detection (zero false background desktop wakeups and
//     zero win32u syscall overhead!).
//   S6R6 (MTS_OPT_S6_RENDER_GALICONS):
//     CMapIconManager::UpdateGalacticObjIcons (0x0177dc10) + UpdateIconArray (0x0177fce0):
//     instant 2ns return in Solar System View when empty, O(N) all_icons compaction on
//     solar-system entry (kills ~80ms O(N^2) 12.5M-op freeze -> ~15us!), and off-screen
//     viewport gating for 0x01797ab0/0x01797b30 with frame-1 refresh flag on re-entry.
//   S6R7 (MTS_RENDER_SMOOTH_INTERACT):
//     CInGameIdler::UpdateTickSpeed (0x00a44a00): during an active zoom/pan/system-entry
//     burst (SP only, speed >= 3, !paused), enforces >=1 rendered frame & smooth tick
//     budget (~50ms) so zoom/system-entry stays 60+ FPS with zero dropped ticks, 100%
//     determinism, and 0 overhead 400ms after interaction stops.
// ============================================================================

namespace s6_render_rva {

// Hooked / patched function RVAs (all verified 0 collisions with Stages 3A-5)
constexpr uint32_t kCollectRenderObjects  = 0x01dcbca0u; // S6R1
constexpr uint32_t kGuiObjDtor            = 0x01de8a30u; // S6R1t1
constexpr uint32_t kGuiObjUnlink          = 0x01de8b10u; // S6R1t2 (7B clean prefix -> 5B E9)
constexpr uint32_t kGuiObjAttachBack      = 0x01de8b90u; // S6R1t3
constexpr uint32_t kGuiObjAttachFront     = 0x01de8bf0u; // S6R1t4
constexpr uint32_t kGuiObjInsertAfter     = 0x01de8c40u; // S6R1t5
constexpr uint32_t kMapIconCullIcons      = 0x0177b450u; // S6R2a
constexpr uint32_t kMapIconMgrUpdate      = 0x0177ab50u; // S6R2b
constexpr uint32_t kGuiHandleInput        = 0x01dcf320u; // S6R3a
constexpr uint32_t kGuiHandleInputLoop    = 0x01dcf98eu; // S6R3b (14B verified patch -> near stub)
constexpr uint32_t kGuiHandleInputResume  = 0x01dcf9fdu; // S6R3b resume target
constexpr uint32_t kIatGetDoubleClickTime = 0x023fdfb8u; // S6R4 IAT slot
constexpr uint32_t kAppUpdateOneFrame     = 0x01c0e8c0u; // S6R5a
constexpr uint32_t kInGameIdlerRender     = 0x00a3b140u; // S6R5b
constexpr uint32_t kUpdateGalObjIcons     = 0x0177dc10u; // S6R6a
constexpr uint32_t kUpdateGalIconArray    = 0x0177fce0u; // S6R6b
constexpr uint32_t kUpdateTickSpeed       = 0x00a44a00u; // S6R7

// Engine helper & devirtualized vtable target RVAs (not hooked)
constexpr uint32_t kGuiObjIsVisible       = 0x00fd36d0u; // movzx eax, [rcx+0xb9]; ret (20/20 vtables)
constexpr uint32_t kGuiObjChildrenVis     = 0x00fd35a0u; // movzx eax, [rcx+0x108]; ret (19/20 vtables)
constexpr uint32_t kGuiRetTrue            = 0x001cbe70u; // mov al, 1; ret
constexpr uint32_t kGuiRetFalse           = 0x0016e4b0u; // xor al, al; ret
constexpr uint32_t kGuiRetZero32          = 0x0016e390u; // xor eax, eax; ret (20/20 vfn+0x48)
constexpr uint32_t kGuiRetVoid            = 0x001726a0u; // ret (22/49 vfn+0x38)
constexpr uint32_t kGuiShouldRenderPtr    = 0x01e52270u; // cmp qword [rcx+0x178], 0; setne al; ret
constexpr uint32_t kCArrayPushBack        = 0x00297a40u; // CArray<void*>::PushBack
constexpr uint32_t kCArrayInsertAt        = 0x00298780u; // CArray<void*>::InsertAt(arr, idx, &elem)
constexpr uint32_t kGuiVisibleCounter     = 0x0339b518u; // uint32_t debug visible widget count
constexpr uint32_t kGuiHitConstA          = 0x03367290u; // arg3 to vfn[+0x90]
constexpr uint32_t kGuiHitConstB          = 0x033672d0u; // 12B template & arg5 to vfn[+0x90]

constexpr uint32_t kCullIconsDebugFlag    = 0x0339a029u; // uint8_t debug wireframe draw flag
constexpr uint32_t kCullIconsApply        = 0x01779f80u; // void __fastcall(SIconCluster*)
constexpr uint32_t kMapIconShouldCull     = 0x017a1370u; // movzx eax, [rcx+0x10]; ret
constexpr uint32_t kGalObjGetCullGroup    = 0x002c7c80u; // mov eax, 5; ret
constexpr uint32_t kGalObjMapIconVtable   = 0x0266c5a0u; // CGalacticObjectMapIcon vtable
constexpr uint32_t kIsPosOnScreenGrid     = 0x0177ec30u; // uint8_t __fastcall(CMapIconManager*, const float* pos3)
constexpr uint32_t kGalIconParallelFor    = 0x01782280u; // SPdxParallelFor for CGalacticObjectMapIcon::vfn+0x10
constexpr uint32_t kPdxTaskPoolPtr        = 0x0384a800u; // CPdxTaskPool* (worker count at +0x6c8)

// Global engine state pointers / flags
constexpr uint32_t kGameStatePtr          = 0x03359b98u; // CGameState* (+0x24 int32 num_players)
constexpr uint32_t kGraphicsPtr           = 0x0339b050u; // CGraphics* (+0x90 uint8_t is_window_active)
constexpr uint32_t kInGameIdlerPtr        = 0x0335a3d8u; // CInGameIdler*
constexpr uint32_t kInMidTickRenderFlag   = 0x02a35848u; // uint8_t saved/set 1 in MidTickRender (0x002e8490)
constexpr uint32_t kInMidTickRenderFlag2  = 0x02a359c0u; // uint8_t saved/set 1 in MidTickRender (0x002e84b4)
constexpr uint32_t kSdlVideoDevicePtr     = 0x02b21568u; // SDL_VideoDevice* (verified via 0x01f98130)
constexpr uint32_t kSdlDevWindowsOff      = 0x308u;      // SDL_Window* head (verified 0x01f6ef83)
constexpr uint32_t kSdlWinFlagsOff        = 0x40u;       // uint32_t SDL_WindowFlags (0x40 = SDL_WINDOW_MINIMIZED)
constexpr uint32_t kSdlWinDriverDataOff   = 0xd8u;       // SDL_WindowData* (verified 0x01f6ef90)
constexpr uint32_t kSdlWinDataHwndOff     = 0x08u;       // HWND (verified 0x01f6ef9c)

// Verified CInGameIdler struct offsets
constexpr uint32_t kIdlerCamVpOff         = 0x298u;      // float[16] (64B VP matrix)
constexpr uint32_t kIdlerCamPosOff        = 0x398u;      // float[3]  (12B camera XYZ)
constexpr uint32_t kIdlerViewedSysOff     = 0x48cu;      // int32_t (-1 = Galaxy View, >=0 = Solar System)
constexpr uint32_t kIdlerGameSpeedOff     = 0x590u;      // int32_t (0..4; 3=Fast, 4=Fastest)
constexpr uint32_t kIdlerGamePausedOff    = 0x594u;      // uint8_t (0=running, 1=paused)
constexpr uint32_t kIdlerInMidTickOff     = 0x5d0u;      // uint8_t (1 inside AdvanceTick/MidTickRender)
constexpr uint32_t kIdlerExitingOff       = 0xaf0u;      // uint8_t (!=0 during exit/load)

// Verified CGraphics struct offsets
constexpr uint32_t kGraphicsActiveOff     = 0x90u;       // uint8_t (0=minimized/inactive, 1=active)

// Verified 12-byte / 14-byte prologue & patch signatures
constexpr uint8_t kSigCollectRenderObjects[12] = {
    0x4d, 0x85, 0xc0, 0x0f, 0x84, 0x13, 0x04, 0x00, 0x00, 0x4c, 0x8b, 0xdc
};
constexpr uint8_t kSigGuiObjDtor[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b
};
constexpr uint8_t kSigGuiObjUnlink[12] = {
    0x48, 0x8b, 0x51, 0x78, 0x48, 0x85, 0xd2, 0x74, 0x08, 0x48, 0x8b, 0x41
};
constexpr uint8_t kSigGuiObjAttachBack[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b
};
constexpr uint8_t kSigGuiObjAttachFront[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b
};
constexpr uint8_t kSigGuiObjInsertAfter[12] = {
    0x48, 0x8b, 0x82, 0x90, 0x00, 0x00, 0x00, 0x48, 0x89, 0x81, 0x90, 0x00
};
constexpr uint8_t kSigMapIconCullIcons[12] = {
    0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41
};
constexpr uint8_t kSigMapIconMgrUpdate[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigGuiHandleInput[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigGuiHandleInputLoop[14] = {
    0x48, 0x8b, 0xbe, 0x68, 0x01, 0x00, 0x00, 0x48, 0x63, 0x86, 0x74, 0x01, 0x00, 0x00
};
constexpr uint8_t kSigAppUpdateOneFrame[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x56, 0x57
};
constexpr uint8_t kSigInGameIdlerRender[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};
constexpr uint8_t kSigUpdateGalObjIcons[12] = {
    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41
};
constexpr uint8_t kSigUpdateGalIconArray[12] = {
    0x4c, 0x8b, 0xdc, 0x53, 0x55, 0x56, 0x48, 0x83, 0xec, 0x60, 0x8b, 0x41
};
constexpr uint8_t kSigUpdateTickSpeed[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};

} // namespace s6_render_rva

// ============================================================================
// Pure Data Structures & Testable Core Algorithms (exposed for test_s6_render)
// ============================================================================

struct S6IconClusterEntry {
    void* icon;
    float x;
    float y;
    float w;
    float h;
};
static_assert(sizeof(S6IconClusterEntry) == 0x18, "S6IconClusterEntry must be 24 bytes");

struct S6IconCluster {
    int32_t            count;       // +0x000 (max 32)
    int32_t            pad;         // +0x004
    S6IconClusterEntry entries[32]; // +0x008..+0x307
    float              bx;          // +0x308
    float              by;          // +0x30c
    float              bw;          // +0x310
    float              bh;          // +0x314
};
static_assert(sizeof(S6IconCluster) == 0x318, "S6IconCluster must match vanilla 0x318 bytes");

struct S6HotClusterBox {
    float   x0;
    float   y0;
    float   x1;
    float   y1;
    int32_t count;
};

struct S6CullIconsScratch {
    std::vector<S6IconClusterEntry> buckets[5];
    std::vector<S6IconCluster>      clusters;
    std::vector<S6HotClusterBox>    boxes;
};

struct S6CullIconsCallbacks {
    uintptr_t fn_should_cull_fast = 0; // 0x017a1370 (movzx eax, [rcx+0x10])
    uintptr_t fn_gal_group_fast   = 0; // 0x002c7c80 (mov eax, 5)
    void (MTS_FASTCALL* apply_cluster)(S6IconCluster*) = nullptr;
};

struct S6CullIconsMetrics {
    uint64_t icons_scanned     = 0;
    uint64_t gal_icons_skipped = 0;
    uint64_t clusters_applied  = 0;
    uint64_t singletons_elided = 0;
};

// S6R2a core: bit-exact single-pass MapIcon clustering with persistent scratch
void s6_cull_icons_core(
    uint8_t* const*             icons,
    int32_t                     count,
    S6CullIconsScratch&         scratch,
    const S6CullIconsCallbacks& cb,
    S6CullIconsMetrics*         metrics);

// S6R1 callbacks & metrics for unit testing without live exe_base
struct S6GuiCollectCallbacks {
    uintptr_t   fn_is_visible       = 0; // 0x00fd36d0 -> byte[0xb9]
    uintptr_t   fn_children_vis     = 0; // 0x00fd35a0 -> byte[0x108]
    uintptr_t   fn_ret_true         = 0; // 0x001cbe70 -> true
    uintptr_t   fn_ret_false        = 0; // 0x0016e4b0 -> false
    uintptr_t   fn_ret_zero32       = 0; // 0x0016e390 -> no-op
    uintptr_t   fn_should_render_p  = 0; // 0x01e52270 -> qword[0x178] != 0
    uint32_t*   visible_counter     = nullptr;
    const void* hit_const_a         = nullptr; // 0x03367290
    const void* hit_const_b         = nullptr; // 0x033672d0 (12B)
    void (MTS_FASTCALL* push_back_slow)(void* arr, void** elem) = nullptr;
};

struct S6GuiCollectMetrics {
    uint64_t nodes_visited = 0;
    uint64_t nodes_skipped = 0;
    uint64_t nodes_emitted = 0;
};

// S6R1v4 Adaptive Per-Parent Giant-Container Mirror:
//   - Mirrors ONLY giant sibling containers (>=256 direct children, NEVER the HUD root).
//   - Starts in Subtree Flat-DFS mode (max depth 14, max 120k nodes) to parallelize ALL
//     ~50k descendant nodes under the 5,000-star map-icon container on 8 threads.
//   - If a giant container's descendants churn (rebuilds without >=4 hits), automatically
//     downgrades that slot to 1-level Direct-Sibling Mirror (zero extra-pass rebuild cost).
static constexpr size_t   kS6MaxSiblingMirrors  = 8u;
static constexpr uint32_t kS6MirrorMinSiblings  = 256u;
static constexpr uint32_t kS6MirrorMaxSiblings  = 200000u;
static constexpr uint32_t kS6SubtreeMaxDepth    = 14u;
static constexpr uint32_t kS6SubtreeMaxNodes    = 120000u;

struct S6FlatGuiNode {
    uint8_t* node;        // CGuiObject*
    uint32_t subtree_end; // index immediately after this node's entire subtree
    int32_t  parent_idx;  // -1 for direct children of the mirrored parent
};
static_assert(sizeof(S6FlatGuiNode) == 16, "S6FlatGuiNode must be 16 bytes");

struct S6SiblingMirror {
    uint8_t*                   parent                  = nullptr;
    uint8_t*                   head                    = nullptr;
    uint8_t*                   tail                    = nullptr;
    uint64_t                   built_epoch             = 0u;
    uint64_t                   built_sub_epoch         = 0u;
    bool                       valid                   = false;
    bool                       subtree_mode            = true;
    bool                       subtree_valid           = false;
    uint32_t                   last_count              = 0u;
    uint32_t                   consecutive_rebuilds    = 0u;
    uint32_t                   cooldown_frames         = 0u;
    uint32_t                   sub_hits_since_rebuild  = 0u;
    uint32_t                   sub_churn_strikes       = 0u;
    std::vector<uint8_t*>      siblings;
    std::vector<uint8_t>       vis_mask;
    std::vector<S6FlatGuiNode> sub_nodes;
    std::vector<uint8_t>       sub_vis_mask;
};

using S6PrescanDispatchFn = void (*)(
    uint8_t* const*              siblings,
    uint8_t*                     vis_mask,
    uint32_t                     count,
    const S6GuiCollectCallbacks& cb,
    void*                        user_ctx);

using S6SubtreePrescanDispatchFn = void (*)(
    const S6FlatGuiNode*         nodes,
    uint8_t*                     vis_mask,
    uint32_t                     count,
    const S6GuiCollectCallbacks& cb,
    void*                        user_ctx);

struct S6SiblingMirrorTable {
    alignas(64) uint8_t*       parents[kS6MaxSiblingMirrors]{};
    std::atomic<uint64_t>      dirty_epoch[kS6MaxSiblingMirrors]{};
    std::atomic<uint64_t>      subtree_dirty_epoch[kS6MaxSiblingMirrors]{};
    std::atomic<uint32_t>      active_count{ 0u };
    std::atomic<uint32_t>      subtree_active_count{ 0u };
    S6SiblingMirror            slots[kS6MaxSiblingMirrors];

    S6PrescanDispatchFn        prescan_dispatch         = nullptr;
    S6SubtreePrescanDispatchFn subtree_prescan_dispatch = nullptr;
    void*                      prescan_user_ctx         = nullptr;

    uint64_t hits                   = 0;
    uint64_t rebuilds               = 0;
    uint64_t par_scans              = 0;
    uint64_t nodes_prescanned       = 0;
    uint64_t subtree_hits           = 0;
    uint64_t subtree_rebuilds       = 0;
    uint64_t subtree_nodes_prescan  = 0;
    uint64_t subtree_downgrades     = 0;
    uint64_t reentrant_bails        = 0;
    uint32_t max_siblings_seen      = 0;
    uint32_t max_subtree_nodes_seen = 0;
};

// Bounded O(1) ancestor invalidation (checks 1 cache line `parents[8]` up to kS6SubtreeMaxDepth hops).
// - Direct parent match: bumps BOTH dirty_epoch and subtree_dirty_epoch.
// - Proper ancestor match (hops >= 2): bumps ONLY subtree_dirty_epoch (keeps 1-level mirror clean!).
void s6_mirror_invalidate_node(
    S6SiblingMirrorTable& tbl,
    void*                 node_ptr,
    bool                  is_direct_parent_arg,
    bool                  destroy_node) noexcept;

// Backwards-compatible wrapper for direct parent invalidation
inline void s6_mirror_invalidate_parent(
    S6SiblingMirrorTable& tbl,
    void*                 parent_ptr,
    bool                  destroy_parent) noexcept
{
    s6_mirror_invalidate_node(tbl, parent_ptr, true, destroy_parent);
}

// Evaluate read-only visibility flags for a contiguous slice [begin, end) of direct siblings.
void s6_prescan_siblings_slice(
    uint8_t* const*              siblings,
    uint8_t*                     vis_mask,
    uint32_t                     begin,
    uint32_t                     end,
    const S6GuiCollectCallbacks& cb);

// Build a bounded Flat DFS pre-order snapshot for a giant container's child list.
bool s6_build_subtree_snapshot(
    uint8_t*                    first_node,
    std::vector<S6FlatGuiNode>& out_nodes,
    uint32_t                    max_nodes = kS6SubtreeMaxNodes,
    uint32_t                    max_depth = kS6SubtreeMaxDepth);

// Evaluate read-only visibility flags for a contiguous slice [begin, end) of a Flat DFS subtree.
void s6_prescan_subtree_slice(
    const S6FlatGuiNode*         nodes,
    uint8_t*                     vis_mask,
    uint32_t                     begin,
    uint32_t                     end,
    const S6GuiCollectCallbacks& cb);

// S6R1/S6R1v3 core: bit-exact CGuiGraphics::CollectRenderObjects replacement
// Pass non-null `mirrors` to enable S6R1v3 Per-Parent Direct-Sibling Mirroring + Parallel Pre-Scan.
void s6_collect_render_objects_core(
    uint8_t*                     gui_gfx,
    const float*                 parent_mat,
    uint8_t*                     first_node,
    const int32_t*               clip_rect,
    void*                        out_render,
    void*                        out_hover,
    void*                        out_extra,
    const S6GuiCollectCallbacks& cb,
    S6GuiCollectMetrics*         metrics,
    S6SiblingMirrorTable*        mirrors = nullptr);

// S6R3 core: bit-exact widget update/focus loop (0x01dcf98e..0x01dcf9fb)
void* s6_gui_update_elements_core(
    uint8_t* const* elems,
    int32_t         count,
    void*           mouse,
    uintptr_t       fn_noop_v38,
    uintptr_t       fn_false_vd0,
    uint64_t*       out_scanned,
    uint64_t*       out_devirt_v38,
    uint64_t*       out_devirt_vd0);

// S6R3b-v2: run widget update/focus loop over pre-filtered active indices (strictly ascending)
void* s6_gui_update_elements_filtered_core(
    uint8_t* const*               elems,
    int32_t                       total_count,
    const std::vector<int32_t>*   active_buckets,
    uint32_t                      num_buckets,
    void*                         mouse,
    uintptr_t                     fn_noop_v38,
    uintptr_t                     fn_false_vd0,
    uint64_t*                     out_scanned,
    uint64_t*                     out_devirt_v38,
    uint64_t*                     out_devirt_vd0);

// S6R6 O(N) all_icons compaction helpers (exposed for unit testing)
int32_t s6_compact_ptrs_by_vtable(void** data, int32_t count, uintptr_t drop_vtable);
int32_t s6_compact_ptrs_by_sorted_set(void** data, int32_t count, const void* const* sorted_drops, size_t num_drops);

// S6R5 pure pacing state machine (exposed for deterministic unit testing)
struct S6PaceInput {
    int64_t now_qpc           = 0;
    bool    window_active     = true;
    bool    has_idler         = true;
    bool    exiting           = false;
    int32_t viewed_system_id  = -1;
    uint8_t game_paused       = 0;
    int32_t game_speed        = 4;
    float   cam_vp[16]        = {};
    float   cam_pos[3]        = {};
    bool    user_input_active = false;
};

struct S6PaceState {
    bool    was_minimized         = false;
    bool    cam_initialized       = false;
    int32_t last_viewed_sys       = -2;
    float   last_vp[16]           = {};
    float   last_pos[3]           = {};
    int64_t input_grace_until_qpc = 0;
    int64_t grace_qpc             = 0;
    int64_t last_rendered_qpc     = 0;
    int64_t last_icon_update_qpc  = 0;
};

struct S6PaceDecision {
    bool is_minimized    = false;
    bool should_pace_ff  = false;
    bool force_immediate = false;
};

S6PaceDecision s6_eval_pace_state(const S6PaceInput& in, S6PaceState& st);

// Returns true iff S6R5b (CInGameIdler::Render) should skip this outer frame.
// Enforces a mandatory GPU/D3D11 command-queue drain floor (min_drain_interval_qpc for
// minimized windows, ff_drain_interval_qpc when fast_hz == 0) so CInGameIdler::Update
// never accumulates an unbounded D3D11/Gfx deferred-release & staging backlog (~180 MB/s
// on 5,000-star galaxies when CInGameIdler::Render is starved indefinitely).
bool s6_should_skip_outer_render(
    const S6PaceDecision& dec,
    int64_t               now_qpc,
    int64_t               last_rendered_qpc,
    int32_t               fast_hz,
    int64_t               pace_interval_qpc,
    int64_t               min_drain_interval_qpc,
    int64_t               ff_drain_interval_qpc,
    bool*                 out_is_min_skip = nullptr) noexcept;

// S6R7 pure smooth-interact tick deferral evaluator (exposed for unit testing)
struct S6SmoothTickInput {
    int64_t  now_qpc              = 0;
    int64_t  smooth_until_qpc     = 0;
    int64_t  last_tick_qpc        = 0;
    int64_t  min_tick_interval    = 0;
    uint32_t rendered_since_tick  = 0;
    bool     is_single_player     = true;
    bool     window_active        = true;
    uint8_t  game_paused          = 0;
    int32_t  game_speed           = 4;
    uint8_t  in_midtick           = 0;
};

// Returns true iff UpdateTickSpeed should defer this tick to keep camera/zoom 60+ FPS.
bool s6_should_defer_tick_for_smooth_interact(const S6SmoothTickInput& in) noexcept;

// S6R4 pure cached double-click time helper (exposed for unit testing)
struct S6DoubleClickCache {
    uint64_t last_refresh_ms = 0;
    uint32_t cached_ms       = 0;
    bool     initialized     = false;
};

uint32_t s6_cached_dblclick_eval(
    uint64_t            now_ms,
    uint64_t            ttl_ms,
    S6DoubleClickCache& cache,
    uint32_t (*query_fn)());

// Zero-hook mid-tick render pre-gate predicate (registered via mts_set_midtick_pregate)
bool s6_should_allow_midtick_render() noexcept;

// ============================================================================
// Standard Module Lifecycle Entry Points
// ============================================================================

OptModuleResult init_opt_s6_render(const MtContext& ctx);
void            shutdown_opt_s6_render(bool process_terminating);
void            append_opt_s6_render_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
