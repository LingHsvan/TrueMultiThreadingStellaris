#pragma once

#include "mac_module.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace mts::mac {

// ============================================================================
// Stage M4A: macOS arm64 OpenGL-on-Metal Render Pacing & Visual/GUI Acceleration
// Target binary: Stellaris Corona Borealis v4.6.2 (9281) native arm64 slice
// LC_UUID: 7187791D-5227-3B7C-A4D1-E39760ED1DA2 (unslid ImageBase 0x100000000)
//
// Strictly visual/UI/input pipeline optimizations — ZERO simulation state mutations:
//   - S6R5a / S6R5b (CApplication::UpdateOneFrame @ 0x02482bdc + CInGameIdler::Render @ 0x00973748)
//     + zero-hook MidTick pre-gate callback registered into opt_mac_scheduler (mac_set_midtick_pregate):
//     Enforces a 4 Hz (minimized) / 2 Hz (fast_hz==0) OpenGL-on-Metal command-queue drain floor
//     so AppleMetalOpenGLRenderer never stalls or accumulates staging backlogs, while instantly
//     waking to 60+ Hz on pause, camera movement, or user input within a 500 ms grace window.
//   - S6R7 (CInGameIdler::UpdateTickSpeed @ 0x00970ed0):
//     Cumulative per-frame simulation budget (default 10 ms per 16 ms frame, 150 ms hold) for
//     60+ FPS camera zoom/pan and solar-system switching with zero asymptotic lerp-tail or
//     entity lock-on throttling.
//   - S6R1 (CGuiGraphics::CollectRenderObjects @ 0x0287ce34 + 5 C2dObject tree hooks):
//     Adaptive per-parent giant-container mirror + 8T QOS_CLASS_USER_INITIATED pre-scan +
//     21/21 devirtualized IsVisible/AreChildrenVisible/PreCollect/ShouldRender.
//   - S6R2a / S6R2b (CMapIconManager::CullIcons @ 0x01dc0ecc + Update @ 0x01dbdb50):
//     Persistent scratch reuse, 1-pass 5-group bucketing (skips all GalacticObjMapIcons in 1 call),
//     L1-dense 20B HotClusterBox AABB overlap, singleton elision, minimized skip w/ restore.
//   - S6R6a / S6R6b (UpdateGalacticObjIcons @ 0x01dbf464 + UpdateIconArray @ 0x01dc2940):
//     2 ns empty solar-system return, O(N) all_icons bulk compaction on system entry, and
//     off-screen grid culling with frame-1 refresh flag ([icon + 0xbb3] = 1).
//   - S6R3a (CGui::HandleInput @ 0x02877094):
//     Event-driven instant wake on events->count > 0 + minimized/MidTick/paced skip.
//   - NSProcessInfo App Nap prevention (MTS_DISABLE_APP_NAP=1 default) + CNTVCT_EL0 24 MHz timer.
// ============================================================================

namespace render_rva {

// Hooked RVAs (verified 4-byte aligned in __TEXT,__text, 0 collisions with Stages M1-M3)
// NOTE: Does NOT touch 0x00973d5c (ShouldRenderMidTickQpc) or 0x007b3ddc (owned by mac-amp-sched).
inline constexpr uintptr_t kRvaAppUpdateOneFrame     = 0x02482bdcu; // CApplication::UpdateOneFrame
inline constexpr uintptr_t kRvaInGameIdlerRender     = 0x00973748u; // CInGameIdler::Render
inline constexpr uintptr_t kRvaUpdateTickSpeed       = 0x00970ed0u; // CInGameIdler::UpdateTickSpeed
inline constexpr uintptr_t kRvaCollectRenderObjects  = 0x0287ce34u; // CGuiGraphics::CollectRenderObjects
inline constexpr uintptr_t kRvaC2dObjDtor            = 0x0287218cu; // C2dObject::~C2dObject
inline constexpr uintptr_t kRvaC2dObjUnlink          = 0x02872260u; // C2dObject::Unlink
inline constexpr uintptr_t kRvaC2dObjAttachBack      = 0x028722f8u; // C2dObject::AttachBack
inline constexpr uintptr_t kRvaC2dObjAttachFront     = 0x02872354u; // C2dObject::AttachFront
inline constexpr uintptr_t kRvaC2dObjInsertAfter     = 0x028723b4u; // C2dObject::InsertAfter
inline constexpr uintptr_t kRvaMapIconCullIcons      = 0x01dc0eccu; // CMapIconManager::CullIcons
inline constexpr uintptr_t kRvaMapIconMgrUpdate      = 0x01dbdb50u; // CMapIconManager::Update
inline constexpr uintptr_t kRvaUpdateGalObjIcons     = 0x01dbf464u; // CMapIconManager::UpdateGalacticObjIcons
inline constexpr uintptr_t kRvaUpdateGalIconArray    = 0x01dc2940u; // UpdateIconArray<CGalacticObjectMapIcon>
inline constexpr uintptr_t kRvaGuiHandleInput        = 0x02877094u; // CGui::HandleInput
inline constexpr uintptr_t kRvaGfxOpenGLUpdateVB     = 0x029e98c4u; // CGfxOpenGL::UpdateVertexBuffer (stream VBO orphaning)

// Verified 12-byte ARM64 prologue signatures matching stellars_arm64 byte-for-byte
inline constexpr uint8_t kSigAppUpdateOneFrame[12] = {
    0xE9, 0x23, 0xBB, 0x6D, 0xF8, 0x5F, 0x01, 0xA9, 0xF6, 0x57, 0x02, 0xA9
};
inline constexpr uint8_t kSigInGameIdlerRender[12] = {
    0xFF, 0x83, 0x04, 0xD1, 0xE9, 0x23, 0x0B, 0x6D, 0xFC, 0x6F, 0x0C, 0xA9
};
inline constexpr uint8_t kSigUpdateTickSpeed[12] = {
    0xFF, 0xC3, 0x02, 0xD1, 0xE9, 0x23, 0x04, 0x6D, 0xFC, 0x6F, 0x05, 0xA9
};
inline constexpr uint8_t kSigCollectRenderObjects[12] = {
    0xFF, 0x43, 0x03, 0xD1, 0xE9, 0x23, 0x06, 0x6D, 0xFC, 0x6F, 0x07, 0xA9
};
inline constexpr uint8_t kSigC2dObjDtor[12] = {
    0xF4, 0x4F, 0xBE, 0xA9, 0xFD, 0x7B, 0x01, 0xA9, 0xFD, 0x43, 0x00, 0x91
};
inline constexpr uint8_t kSigC2dObjUnlink[12] = {
    0x0A, 0x38, 0x40, 0xF9, 0x6A, 0x00, 0x00, 0xB4, 0x08, 0x34, 0x40, 0xF9
};
inline constexpr uint8_t kSigC2dObjAttachBack[12] = {
    0xF4, 0x4F, 0xBE, 0xA9, 0xFD, 0x7B, 0x01, 0xA9, 0xFD, 0x43, 0x00, 0x91
};
inline constexpr uint8_t kSigC2dObjAttachFront[12] = {
    0xF4, 0x4F, 0xBE, 0xA9, 0xFD, 0x7B, 0x01, 0xA9, 0xFD, 0x43, 0x00, 0x91
};
inline constexpr uint8_t kSigC2dObjInsertAfter[12] = {
    0x28, 0x44, 0x40, 0xF9, 0x08, 0x44, 0x00, 0xF9, 0x29, 0x38, 0x40, 0xF9
};
inline constexpr uint8_t kSigMapIconCullIcons[12] = {
    0xEB, 0x2B, 0xB8, 0x6D, 0xE9, 0x23, 0x01, 0x6D, 0xFC, 0x6F, 0x02, 0xA9
};
inline constexpr uint8_t kSigMapIconMgrUpdate[12] = {
    0xFA, 0x67, 0xBB, 0xA9, 0xF8, 0x5F, 0x01, 0xA9, 0xF6, 0x57, 0x02, 0xA9
};
inline constexpr uint8_t kSigUpdateGalObjIcons[12] = {
    0xE9, 0x23, 0xB9, 0x6D, 0xFC, 0x6F, 0x01, 0xA9, 0xFA, 0x67, 0x02, 0xA9
};
inline constexpr uint8_t kSigUpdateGalIconArray[12] = {
    0xFF, 0x43, 0x02, 0xD1, 0xF8, 0x5F, 0x05, 0xA9, 0xF6, 0x57, 0x06, 0xA9
};
inline constexpr uint8_t kSigGuiHandleInput[12] = {
    0xFF, 0x43, 0x05, 0xD1, 0xFC, 0x6F, 0x0F, 0xA9, 0xFA, 0x67, 0x10, 0xA9
};
inline constexpr uint8_t kSigGfxOpenGLUpdateVB[12] = {
    0xFA, 0x67, 0xBB, 0xA9, 0xF8, 0x5F, 0x01, 0xA9, 0xF6, 0x57, 0x02, 0xA9
};

// Unhooked engine helper & vtable target offsets (non-kRva* names so verify_macos.py treats only hooked sites)
inline constexpr uintptr_t kFnPreCollectRet0      = 0x015eac48u; // mov w0, #0; ret
inline constexpr uintptr_t kFnShouldRenderRet1    = 0x015eac50u; // mov w0, #1; ret
inline constexpr uintptr_t kFnIsVisibleByteB1     = 0x015eac58u; // ldrb w0, [x0, #0xb1]; ret
inline constexpr uintptr_t kFnChildrenVisByteF8   = 0x015ead40u; // ldrb w0, [x0, #0xf8]; ret
inline constexpr uintptr_t kFnChildrenVisRet1     = 0x02896c38u; // mov w0, #1; ret
inline constexpr uintptr_t kFnShouldRenderFlag14F = 0x02888dc8u; // CTextObject/ptr/flag at +0x14f/+0x140
inline constexpr uintptr_t kFnCArrayPushBack      = 0x0287fcf0u; // CArray<void*>::PushBack
inline constexpr uintptr_t kFnCArrayInsertAt      = 0x01dcf6a4u; // CArray<void*>::InsertAt
inline constexpr uintptr_t kFnTaskPoolPair        = 0x02795f58u; // returns {pool, 1}
inline constexpr uintptr_t kFnTaskPForDescInit    = 0x02795748u; // SPdxParallelForDesc init
inline constexpr uintptr_t kFnGalIconParallelFor  = 0x01dcf818u; // SPdxParallelFor for CGalacticObjectMapIcon::vt+0x18
inline constexpr uintptr_t kFnMapIconShouldCull   = 0x01db9b94u; // ldrb w0, [x0, #0x10]; ret
inline constexpr uintptr_t kFnGalObjGetCullGroup  = 0x01d7b7b0u; // mov w0, #5; ret
inline constexpr uintptr_t kFnApplyClusterPos     = 0x01db9b9cu; // sets [icon+0x74/+0x78]=pos2, [icon+0x7c]=1
inline constexpr uintptr_t kFnShouldRenderRet0    = 0x0179643cu; // mov w0, #0; ret

// Unhooked global data / vtable / string offsets in __DATA / __DATA_CONST / __TEXT
inline constexpr uintptr_t kGlobalInGameIdlerPtr  = 0x035f81e0u; // CInGameIdler*
inline constexpr uintptr_t kGlobalGameStatePtr    = 0x035f81f8u; // CGameState*
inline constexpr uintptr_t kGlobalGraphicsPtr     = 0x03600530u; // CGraphics*
inline constexpr uintptr_t kGlobalInMidTickFlag   = 0x035b5cf8u; // uint8_t saved/set 1 in MidTickRender (0x007b3ce4)
inline constexpr uintptr_t kGlobalInMidTickFlag2  = 0x035b5cb8u; // uint8_t saved/set 1 in MidTickRender (0x007b3ce4)
inline constexpr uintptr_t kGlobalGuiVisCounter   = 0x0360215cu; // uint32_t debug visible widget count
inline constexpr uintptr_t kGlobalGuiHitConstA    = 0x03602168u; // const void* arg1 to HitTest
inline constexpr uintptr_t kGlobalGuiHitConstB    = 0x036021a8u; // float[3] + ptr arg to HitTest
inline constexpr uintptr_t kGlobalCullDebugFlag   = 0x035f82adu; // uint8_t debug wireframe draw flag
inline constexpr uintptr_t kGlobalGalMapScale     = 0x035edbc8u; // float galaxy map scale for screen grid
inline constexpr uintptr_t kGlobalGalPForLinePair = 0x02f8f798u; // uint64_t {3, 1} for GalIcon SPdxParallelFor
inline constexpr uintptr_t kGlobalGlBindBufferPtr = 0x03604710u; // PFNGLBINDBUFFERARBPROC
inline constexpr uintptr_t kGlobalGlBufferDataPtr = 0x03604718u; // PFNGLBUFFERDATAARBPROC
inline constexpr uintptr_t kGlobalGlBufferSubPtr  = 0x03604720u; // PFNGLBUFFERSUBDATAARBPROC
inline constexpr uintptr_t kStrMapIconsCpp        = 0x031282b6u; // ".../mapicons.cpp"
inline constexpr uintptr_t kStrUpdateIcons        = 0x0312831cu; // "UpdateIcons"
inline constexpr uintptr_t kVtblGalObjMapIcon     = 0x034711a0u; // CGalacticObjectMapIcon vtable

// Verified arm64 CInGameIdler / CGraphics / CGameState struct offsets
inline constexpr uint32_t kOffIdlerCamVp          = 0x288u; // float[16] (CCamera + 0x80)
inline constexpr uint32_t kOffIdlerCamPos         = 0x388u; // float[3]  (CCamera + 0x180)
inline constexpr uint32_t kOffIdlerViewedSys      = 0x47cu; // int32_t   (CCamera + 0x274; -1 = Galaxy View)
inline constexpr uint32_t kOffIdlerCamLockType    = 0x490u; // int32_t   (CCamera + 0x288; 10 = unlocked)
inline constexpr uint32_t kOffIdlerCamLockId      = 0x494u; // int32_t   (CCamera + 0x28c; -1 = unlocked)
inline constexpr uint32_t kOffIdlerGameSpeed      = 0x580u; // int32_t   (0..4; 3=Fast, 4=Fastest)
inline constexpr uint32_t kOffIdlerGamePaused     = 0x584u; // uint8_t   (0=running, 1=paused)
inline constexpr uint32_t kOffIdlerInMidTick      = 0x5b8u; // uint8_t   (1 inside AdvanceTick/MidTickRender)
inline constexpr uint32_t kOffIdlerExiting        = 0xa48u; // uint8_t   (!=0 during exit/load)

inline constexpr uint32_t kOffGraphicsActive      = 0x90u;  // uint8_t   (0=inactive/minimized, 1=active)
inline constexpr uint32_t kOffGameStateSubTick    = 0x08u;  // int32_t   (sub-tick 0..9; %10==9 -> next is day tick)
inline constexpr uint32_t kOffGameStateNumPlayers = 0x24u;  // int32_t   (player count <=1 -> single-player)

} // namespace render_rva

// ============================================================================
// Apple Silicon Hardware Timer Helpers (1-cycle CNTVCT_EL0 / CNTFRQ_EL0)
// ============================================================================

inline uint64_t mac_cntfrq_hz() noexcept {
    uint64_t hz = 0;
#if defined(__aarch64__) || defined(__arm64__)
    asm volatile("mrs %0, cntfrq_el0" : "=r"(hz));
#endif
    return (hz > 0u) ? hz : 24000000ULL;
}

inline uint64_t mac_cntvct_now() noexcept {
    uint64_t ticks = 0;
#if defined(__aarch64__) || defined(__arm64__)
    asm volatile("mrs %0, cntvct_el0" : "=r"(ticks));
#endif
    return ticks;
}

// ============================================================================
// Pure Data Structures & Testable Core Algorithms (exposed for test_mac_render)
// ============================================================================

struct MacVec2f {
    float x;
    float y;
};

struct MacVec3f {
    float x;
    float y;
    float z;
};

struct MacVec4f {
    float x;
    float y;
    float z;
    float w;
};

struct MacIconClusterEntry {
    void* icon;
    float x;
    float y;
    float w;
    float h;
};
static_assert(sizeof(MacIconClusterEntry) == 0x18, "MacIconClusterEntry must be 24 bytes");

struct MacIconCluster {
    int32_t             count;       // +0x000 (max 32)
    int32_t             pad;         // +0x004
    MacIconClusterEntry entries[32]; // +0x008..+0x307
    float               bx;          // +0x308
    float               by;          // +0x30c
    float               bw;          // +0x310
    float               bh;          // +0x314
};
static_assert(sizeof(MacIconCluster) == 0x318, "MacIconCluster must be 0x318 bytes");

struct MacHotClusterBox {
    float   x0;
    float   y0;
    float   x1;
    float   y1;
    int32_t count;
};

struct MacCullIconsScratch {
    std::vector<MacIconClusterEntry> buckets[5];
    std::vector<MacIconCluster>      clusters;
    std::vector<MacHotClusterBox>    boxes;
};

struct MacCullIconsCallbacks {
    uintptr_t fn_should_cull_fast = 0; // kFnMapIconShouldCull -> byte[+0x10]
    uintptr_t fn_gal_group_fast   = 0; // kFnGalObjGetCullGroup -> 5
    void (*apply_pos)(void* icon, const float* pos2) = nullptr;
};

struct MacCullIconsMetrics {
    uint64_t icons_scanned     = 0;
    uint64_t gal_icons_skipped = 0;
    uint64_t clusters_applied  = 0;
    uint64_t singletons_elided = 0;
};

// S6R2a core: bit-exact single-pass MapIcon clustering with persistent scratch
void mac_cull_icons_core(
    uint8_t* const*              icons,
    int32_t                      count,
    MacCullIconsScratch&         scratch,
    const MacCullIconsCallbacks& cb,
    MacCullIconsMetrics*         metrics);

// S6R1 callbacks & metrics for unit testing without live exe_base
struct MacGuiCollectCallbacks {
    uintptr_t   fn_is_visible      = 0; // kFnIsVisibleByteB1 -> byte[+0xb1]
    uintptr_t   fn_children_vis    = 0; // kFnChildrenVisByteF8 -> byte[+0xf8]
    uintptr_t   fn_children_ret1   = 0; // kFnChildrenVisRet1 -> true
    uintptr_t   fn_ret_true        = 0; // kFnShouldRenderRet1 -> true
    uintptr_t   fn_ret_false       = 0; // kFnPreCollectRet0 / kFnShouldRenderRet0 -> false
    uintptr_t   fn_should_render_f = 0; // kFnShouldRenderFlag14F -> short/long ptr check
    uint32_t*   visible_counter    = nullptr;
    const void* hit_const_a        = nullptr;
    const void* hit_const_b        = nullptr; // 12B float[3]
    void* (*push_back_slow)(void* arr, int32_t idx, void** elem) = nullptr;
};

struct MacGuiCollectMetrics {
    uint64_t nodes_visited = 0;
    uint64_t nodes_skipped = 0;
    uint64_t nodes_emitted = 0;
};

static constexpr size_t   kMacMaxSiblingMirrors = 8u;
static constexpr uint32_t kMacMirrorMinSiblings = 256u;
static constexpr uint32_t kMacMirrorMaxSiblings = 200000u;
static constexpr uint32_t kMacSubtreeMaxDepth   = 14u;
static constexpr uint32_t kMacSubtreeMaxNodes   = 120000u;

struct MacFlatGuiNode {
    uint8_t* node;        // C2dObject*
    uint32_t subtree_end; // index immediately after this node's entire subtree
    int32_t  parent_idx;  // -1 for direct children of mirrored parent
};
static_assert(sizeof(MacFlatGuiNode) == 16, "MacFlatGuiNode must be 16 bytes");

struct MacSiblingMirror {
    uint8_t*                    parent                 = nullptr;
    uint8_t*                    head                   = nullptr;
    uint8_t*                    tail                   = nullptr;
    uint64_t                    built_epoch            = 0u;
    uint64_t                    built_sub_epoch        = 0u;
    bool                        valid                  = false;
    bool                        subtree_mode           = true;
    bool                        subtree_valid          = false;
    uint32_t                    last_count             = 0u;
    uint32_t                    consecutive_rebuilds   = 0u;
    uint32_t                    cooldown_frames        = 0u;
    uint32_t                    sub_hits_since_rebuild = 0u;
    uint32_t                    sub_churn_strikes      = 0u;
    std::vector<uint8_t*>       siblings;
    std::vector<uint8_t>        vis_mask;
    std::vector<MacFlatGuiNode> sub_nodes;
    std::vector<uint8_t>        sub_vis_mask;
};

using MacPrescanDispatchFn = void (*)(
    uint8_t* const*               siblings,
    uint8_t*                      vis_mask,
    uint32_t                      count,
    const MacGuiCollectCallbacks& cb,
    void*                         user_ctx);

using MacSubtreePrescanDispatchFn = void (*)(
    const MacFlatGuiNode*         nodes,
    uint8_t*                      vis_mask,
    uint32_t                      count,
    const MacGuiCollectCallbacks& cb,
    void*                         user_ctx);

struct MacSiblingMirrorTable {
    alignas(kAppleCacheLine) uint8_t*              parents[kMacMaxSiblingMirrors]{};
    alignas(kAppleCacheLine) std::atomic<uint64_t> dirty_epoch[kMacMaxSiblingMirrors]{};
    alignas(kAppleCacheLine) std::atomic<uint64_t> subtree_dirty_epoch[kMacMaxSiblingMirrors]{};
    alignas(kAppleCacheLine) std::atomic<uint32_t> active_count{ 0u };
    std::atomic<uint32_t>                          subtree_active_count{ 0u };
    MacSiblingMirror                               slots[kMacMaxSiblingMirrors];

    MacPrescanDispatchFn        prescan_dispatch         = nullptr;
    MacSubtreePrescanDispatchFn subtree_prescan_dispatch = nullptr;
    void*                       prescan_user_ctx         = nullptr;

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

void mac_mirror_invalidate_node(
    MacSiblingMirrorTable& tbl,
    void*                  node_ptr,
    bool                   is_direct_parent_arg,
    bool                   destroy_node) noexcept;

void mac_prescan_siblings_slice(
    uint8_t* const*               siblings,
    uint8_t*                      vis_mask,
    uint32_t                      begin,
    uint32_t                      end,
    const MacGuiCollectCallbacks& cb);

bool mac_build_subtree_snapshot(
    uint8_t*                     first_node,
    std::vector<MacFlatGuiNode>& out_nodes,
    uint32_t                     max_nodes = kMacSubtreeMaxNodes,
    uint32_t                     max_depth = kMacSubtreeMaxDepth);

void mac_prescan_subtree_slice(
    const MacFlatGuiNode*         nodes,
    uint8_t*                      vis_mask,
    uint32_t                      begin,
    uint32_t                      end,
    const MacGuiCollectCallbacks& cb);

void mac_collect_render_objects_core(
    uint8_t*                      gui_gfx,
    const float*                  parent_mat,
    uint8_t*                      first_node,
    const int32_t*                clip_rect,
    void*                         out_render,
    void*                         out_hover,
    void*                         out_extra,
    const MacGuiCollectCallbacks& cb,
    MacGuiCollectMetrics*         metrics,
    MacSiblingMirrorTable*        mirrors = nullptr);

// S6R6 helpers
int32_t mac_compact_ptrs_by_vtable(void** data, int32_t count, uintptr_t drop_vtable) noexcept;
int32_t mac_compact_ptrs_by_sorted_set(
    void**             data,
    int32_t            count,
    const void* const* sorted_drops,
    size_t             num_drops) noexcept;

bool mac_is_pos_on_screen_grid(
    const uint8_t* grid_cells,
    int32_t        grid_size,
    float          gal_map_scale,
    const float*   pos3) noexcept;

// S6R5 pure pacing state machine (CNTVCT_EL0 ticks)
struct MacPaceInput {
    int64_t now_ticks         = 0;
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

struct MacPaceState {
    bool    was_minimized          = false;
    bool    cam_initialized        = false;
    int32_t last_viewed_sys        = -2;
    float   last_vp[16]            = {};
    float   last_pos[3]            = {};
    int64_t input_grace_until_tick = 0;
    int64_t grace_ticks            = 0;
    int64_t last_rendered_tick     = 0;
    int64_t last_icon_update_tick  = 0;
};

struct MacPaceDecision {
    bool is_minimized    = false;
    bool should_pace_ff  = false;
    bool force_immediate = false;
};

MacPaceDecision mac_eval_pace_state(const MacPaceInput& in, MacPaceState& st) noexcept;

bool mac_should_skip_outer_render(
    const MacPaceDecision& dec,
    int64_t                now_ticks,
    int64_t                last_rendered_tick,
    int32_t                fast_hz,
    int64_t                pace_interval_ticks,
    int64_t                min_drain_interval_ticks,
    int64_t                ff_drain_interval_ticks,
    bool*                  out_is_min_skip = nullptr) noexcept;

// S6R7 pure smooth-interact helpers
void mac_resolve_smooth_config(int32_t* out_budget_ms, int32_t* out_hold_ms) noexcept;

bool mac_eval_smooth_cam_trigger(
    int64_t      now_ticks,
    int64_t      sample_period_ticks,
    int32_t      viewed_system_id,
    const float* cam_vp,
    const float* cam_pos,
    bool         focused_or_inside,
    bool         cam_locked,
    bool         cam_input_active,
    bool*        io_initialized,
    int32_t*     io_last_viewed_sys,
    float*       io_last_vp,
    float*       io_last_pos,
    int64_t*     io_last_sample_tick,
    bool*        out_is_sys_switch,
    bool*        out_perceptible_cam_moved,
    bool*        out_lock_suppressed) noexcept;

bool mac_smooth_budget_should_defer(
    int64_t   now_ticks,
    int64_t   smooth_until_tick,
    int64_t   frame_period_ticks,
    int64_t   sim_budget_ticks,
    bool      is_single_player,
    bool      window_active,
    uint8_t   game_paused,
    int32_t   game_speed,
    uint8_t   in_midtick,
    bool      upcoming_is_day_tick,
    bool*     io_window_active,
    int64_t*  io_window_start_tick,
    int64_t*  io_sim_used_ticks,
    uint32_t* io_ticks_in_window,
    uint32_t  rendered_since_tick,
    int64_t   est_subtick_ticks,
    int64_t   last_day_tick_ticks) noexcept;

void mac_smooth_budget_record_tick(
    int64_t   tick_start_tick,
    int64_t   tick_dur_ticks,
    bool      was_day_tick,
    bool*     io_window_active,
    int64_t*  io_window_start_tick,
    int64_t*  io_sim_used_ticks,
    uint32_t* io_ticks_in_window,
    int64_t*  io_est_subtick_ticks,
    int64_t*  io_last_day_tick_ticks) noexcept;

// Mid-tick pre-gate predicate (registered into mac-amp-sched when present)
bool mac_should_allow_midtick_render();

// NSProcessInfo App Nap activity token helpers (testable on live macOS)
void* mac_acquire_app_nap_token(const char* reason = "TrueMultiThreadingStellaris Render & Simulation") noexcept;
void  mac_release_app_nap_token(void* token) noexcept;

// ============================================================================
// Standard Module Lifecycle Entry Points
// ============================================================================

MacModuleStatus init_opt_mac_render(const MacContext& ctx);
void            shutdown_opt_mac_render();

} // namespace mts::mac
