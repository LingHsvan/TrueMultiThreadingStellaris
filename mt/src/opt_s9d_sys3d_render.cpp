#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s9d_sys3d_render.h"

#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace mts::s9 {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2, TimeDateStamp 0x6b12a621)
// Verified directly via .github/Scripts/inspect_rva.py --target 4.6.2
// ============================================================================
constexpr uint8_t kSigShipGraphicsMgrUpdate[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x68, 0x18, 0x48
};
constexpr uint8_t kSigShipGraphicsUpdate[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x10, 0x4c, 0x89, 0x48, 0x20, 0x55
};
constexpr uint8_t kSigShipGraphicsTransform[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x10, 0x48, 0x89, 0x70, 0x18, 0x55
};
constexpr uint8_t kSigShipGraphicsDestroy[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};

constexpr S9DSys3dRenderVerifyEntry kVerifyTable[] = {
    { "S9D1_ShipGraphicsMgrUpdate", s9d_rva::kShipGraphicsMgrUpdate, kSigShipGraphicsMgrUpdate, sizeof(kSigShipGraphicsMgrUpdate), false },
    { "S9D2_ShipGraphicsUpdate",    s9d_rva::kShipGraphicsUpdate,    kSigShipGraphicsUpdate,    sizeof(kSigShipGraphicsUpdate),    false },
    { "S9D3_ShipGraphicsTransform", s9d_rva::kShipGraphicsTransform, kSigShipGraphicsTransform, sizeof(kSigShipGraphicsTransform), false },
    { "S9D4_ShipGraphicsDestroy",   s9d_rva::kShipGraphicsDestroy,   kSigShipGraphicsDestroy,   sizeof(kSigShipGraphicsDestroy),   false },
};

// ============================================================================
// Engine Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================
using ShipGraphicsMgrUpdateFn    = void     (__fastcall*)(void* mgr, float dt_real, float dt_sim, void* view_ctx);
using ShipGraphicsUpdateFn       = uint8_t  (__fastcall*)(void* self, float dt_sim, float dt_real, void* scene_gfx, void* view_ctx);
using ShipGraphicsTransformFn    = void     (__fastcall*)(void* self, float dt_sim, void* scene_gfx);
using ShipGraphicsDestroyFn      = void     (__fastcall*)(void* self, void* scene_gfx);

using ShipGraphicsCtorFn         = void*    (__fastcall*)(void* out_buf, void* ship, void* mgr);
using ShipGraphicsFieldDtorFn    = void     (__fastcall*)(void* buf);
using TrailEffectCtorFn          = void*    (__fastcall*)(void* out_buf);
using MgrInsertShipGfxAtFn       = void     (__fastcall*)(void* mgr, int32_t idx, const void* elem);
using MgrInsertTrailAtFn         = void     (__fastcall*)(void* arr_18, int32_t idx, const void* elem);
using MgrRemoveShipGraphicsAtFn  = void     (__fastcall*)(void* mgr, int32_t idx);
using MgrShouldShowShipInSysFn   = uint8_t  (__fastcall*)(const void* mgr, const void* ship);
using MgrUpdateFleetEffectsFn    = void     (__fastcall*)(void* mgr, float dt_sim);

using ShipGraphicsSyncOverrideFn = void     (__fastcall*)(void* self, void* fleet);
using ShipGraphicsOrderSpecialFn = uint8_t  (__fastcall*)(void* self, void* ship, void* fleet, void* pdx_entity, float dt_real);
using ShipGraphicsApplyShaderFn  = void     (__fastcall*)(void* self, void* ship, void* pdx_entity);
using ShipGraphicsDeathKinFn     = void     (__fastcall*)(void* self, float dt_real, void* pdx_entity);
using ShipGraphicsSubFxFn        = void     (__fastcall*)(void* self, void* ship, void* scene_gfx);
using ShipGraphicsUpdateDmgFxFn  = void     (__fastcall*)(void* self, float dt_real, void* scene_gfx);
using ShipGraphicsStartFadeFn    = uint8_t  (__fastcall*)(void* self, float dt_real, void* ship, void* pdx_entity, uint8_t any_hit_flag);
using ShipShouldRenderInSysFn    = uint8_t  (__fastcall*)(const void* ship);

using ShipGraphicsEnsureEntFn    = void     (__fastcall*)(void* self, void* ship, void* fleet, int32_t mode);
using ShipGraphicsUpdatePoseFn   = void     (__fastcall*)(void* self, void* ship, void* fleet, int32_t mode, float dt_sim, void* scene_gfx);
using CalcHullRatioFixedFn       = int64_t* (__fastcall*)(int64_t* out_fp, const void* cur_hp_fp, const void* max_hp_fp);
using GetShipColorSourceFn       = uint8_t* (__fastcall*)(void* ship);
using CopyShipColorUniformsFn    = void     (__fastcall*)(void* dst_26c, const void* src_2bc);
using ShipGraphicsDestroyMeshFn  = void     (__fastcall*)(void* self, void* scene_gfx);
using GfxEffectHandleFn          = void     (__fastcall*)(void* scene_gfx, void* handle_slot_ptr);
using CArrayU32RemoveRangeFn     = void     (__fastcall*)(void* arr, int32_t begin_idx, int32_t end_idx);
using GetObserverCountryFn       = uint8_t* (__fastcall*)(void* game_state);

using BoolVtFn                   = uint8_t     (__fastcall*)(const void* obj);
using BoolVt2Fn                  = uint8_t     (__fastcall*)(const void* obj, const void* arg1);
using PtrVtFn                    = void*       (__fastcall*)(void* obj);
using ConstPtrVtFn               = const void* (__fastcall*)(const void* obj);
using VirtualDeleteFn            = void        (__fastcall*)(void* obj, uint32_t flags);

// ============================================================================
// SDL Window Offsets (matching opt_s6_render.h audited v4.6.2 layout)
// ============================================================================
constexpr size_t kSdlDevWindowsOff     = 0x308u;
constexpr size_t kSdlWinFlagsOff       = 0x040u; // 0x40 = SDL_WINDOW_MINIMIZED
constexpr size_t kSdlWinDriverDataOff  = 0x0d8u;
constexpr size_t kSdlWinDataHwndOff    = 0x008u;

// ============================================================================
// Runtime State (Main-Thread Render/Pacing Singleton — 0 static .tls bytes!)
// ============================================================================
struct S9DFleetOrderCache {
    const uint8_t* fleet                    = nullptr;
    bool           fleet_valid              = false;
    bool           fleet_hidden_bit5        = false;
    bool           has_special_order_120    = false;
    bool           may_need_mia_fx          = true;
    bool           may_need_work_beam_fx    = true;
};

struct S9DFrameContext {
    bool           active                   = false;
    bool           in_sys_view              = false;
    int32_t        viewed_sys_h             = -1;
    uint32_t       viewed_galobj_handle     = 0xFFFFFFFFu;
    bool           viewed_galobj_valid      = false;
    bool           is_observer_mode         = false;
    bool           game_paused              = false;
    S9DFleetOrderCache fleet_cache{};
};

struct S9DRuntime {
    uintptr_t exe_base               = 0;
    MtLogFn   log_fn                 = nullptr;

    bool      enabled                = false;
    bool      installed              = false;
    bool      enable_subtick_dedup   = false;
    bool      enable_mgr_update      = false;
    bool      enable_ship_gfx        = false;
    uint32_t  verify_stride          = 0;
    uint32_t  hooks_ok               = 0;
    uint32_t  hooks_failed           = 0;

    int32_t   grace_ms               = 250;
    int32_t   max_dedup_ms           = 250;
    int64_t   qpc_freq               = 10000000LL;
    int64_t   grace_qpc              = 2500000LL;
    int64_t   max_dedup_qpc          = 2500000LL;

    // 0.5 ms RDTSC negative-decision fast path for ShouldRenderMidTick (~50,000x/day)
    uint64_t  rdtsc_suppress_ttl     = 1000000ULL;
    uint64_t  last_suppress_tsc      = 0ULL;
    uint32_t  last_suppress_subtick  = 0u;
    bool      suppress_cache_active  = false;

    // 16 ms-throttled window/input polling state
    HWND      main_hwnd              = nullptr;
    uint64_t  last_iconic_poll_ms    = 0ULL;
    bool      cached_is_iconic       = false;
    uint64_t  last_input_poll_ms     = 0ULL;
    bool      cached_input_active    = false;
    bool      cursor_initialized     = false;
    POINT     last_cursor_pos{};

    S9DSubtickDedupState dedup_state{};
    S9DFrameContext      frame_ctx{};

    // Original trampolines
    ShipGraphicsMgrUpdateFn   orig_mgr_update          = nullptr;
    ShipGraphicsUpdateFn      orig_ship_gfx_update     = nullptr;
    ShipGraphicsTransformFn   orig_ship_gfx_transform  = nullptr;
    ShipGraphicsDestroyFn     orig_ship_gfx_destroy    = nullptr;

    // Bound engine helpers
    ShipGraphicsCtorFn        fn_ship_gfx_ctor         = nullptr;
    ShipGraphicsFieldDtorFn   fn_ship_gfx_field_dtor   = nullptr;
    TrailEffectCtorFn         fn_trail_ctor            = nullptr;
    S9DTrailAssignFn          fn_trail_assign          = nullptr;
    S9DTrailUpdateFn          fn_trail_update          = nullptr;
    MgrInsertShipGfxAtFn      fn_mgr_insert_ship_gfx   = nullptr;
    MgrInsertTrailAtFn        fn_mgr_insert_trail      = nullptr;
    MgrRemoveShipGraphicsAtFn fn_mgr_remove_ship_gfx   = nullptr;
    MgrShouldShowShipInSysFn  fn_mgr_should_show_ship  = nullptr;
    MgrUpdateFleetEffectsFn   fn_mgr_update_fleet_fx   = nullptr;

    S9DShieldHitUpdateFn      fn_shield_hit_update     = nullptr;
    S9DShieldHitReleaseFn     fn_shield_hit_release    = nullptr;
    S9DShieldHitMoveAssignFn  fn_shield_hit_move       = nullptr;
    S9DShieldHitRemoveRangeFn fn_shield_hit_rem_range  = nullptr;

    ShipGraphicsSyncOverrideFn fn_sync_override        = nullptr;
    ShipGraphicsOrderSpecialFn fn_order_special        = nullptr;
    ShipGraphicsApplyShaderFn  fn_apply_shader         = nullptr;
    ShipGraphicsDeathKinFn     fn_death_kinematic      = nullptr;
    ShipGraphicsSubFxFn        fn_update_jump_fx       = nullptr;
    ShipGraphicsUpdateDmgFxFn  fn_update_dmg_fx        = nullptr;
    ShipGraphicsSubFxFn        fn_update_mia_fx        = nullptr;
    ShipGraphicsSubFxFn        fn_update_aura_fx       = nullptr;
    ShipGraphicsStartFadeFn    fn_start_death_fade     = nullptr;
    ShipShouldRenderInSysFn    fn_ship_should_render   = nullptr;

    ShipGraphicsEnsureEntFn    fn_ensure_entities      = nullptr;
    ShipGraphicsUpdatePoseFn   fn_update_pose          = nullptr;
    CalcHullRatioFixedFn       fn_calc_hull_ratio      = nullptr;
    GetShipColorSourceFn       fn_get_ship_color_src   = nullptr;
    CopyShipColorUniformsFn    fn_copy_color_uniforms  = nullptr;
    ShipGraphicsDestroyMeshFn  fn_destroy_meshes       = nullptr;
    GfxEffectHandleFn          fn_gfx_release_handle   = nullptr;
    GfxEffectHandleFn          fn_gfx_stop_handle      = nullptr;
    CArrayU32RemoveRangeFn     fn_carray_u32_rem_range = nullptr;
    GetObserverCountryFn       fn_get_observer_country = nullptr;

    uintptr_t va_fn_ret_true          = 0;
    uintptr_t va_fn_ret_false         = 0;
    uintptr_t va_fn_ship_get_coord    = 0;
    uintptr_t va_fn_ship_is_in_sys    = 0;
    uintptr_t va_vtable_ship_gfx      = 0;

    // Telemetry counters
    uint64_t midtick_polls                  = 0;
    uint64_t midtick_allowed                = 0;
    uint64_t midtick_suppressed_dup         = 0;
    uint64_t midtick_rdtsc_fast_skips       = 0;
    uint64_t midtick_input_wakes            = 0;
    uint64_t midtick_cam_wakes              = 0;
    uint64_t midtick_safety_floor_allows    = 0;

    uint64_t mgr_frames                     = 0;
    uint64_t dying_trails_scanned           = 0;
    uint64_t dying_trails_inline_timer      = 0;
    uint64_t dying_trails_expired           = 0;
    uint64_t dying_trails_copies_saved      = 0;
    uint64_t timestamps_compacted           = 0;
    uint64_t galaxy_ships_prefiltered       = 0;
    uint64_t active_ships_updated           = 0;

    uint64_t ship_gfx_updates               = 0;
    uint64_t shield_hits_scanned            = 0;
    uint64_t shield_hits_expired            = 0;
    uint64_t shield_hits_moves_saved        = 0;
    uint64_t sub_fx_noop_skips              = 0;
    uint64_t transform_fast_calls           = 0;
    uint64_t destroy_null_releases_elided   = 0;

    std::atomic<uint64_t> verify_checks{ 0 };
    std::atomic<uint64_t> verify_mismatches{ 0 };
};

S9DRuntime g_s9d{};

// ============================================================================
// Low-Level Inline Helpers
// ============================================================================
inline int64_t s9d_qpc_now() noexcept {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

inline bool s9d_float_arr_changed(
    const float* a,
    const float* b,
    size_t       n,
    float        eps) noexcept
{
    for (size_t i = 0; i < n; ++i) {
        const float d = a[i] - b[i];
        if (!(d <= eps && d >= -eps)) { // catches NaN as changed safely
            return true;
        }
    }
    return false;
}

template <size_t ByteOffset>
inline uint8_t s9d_call_vt_bool(const void* obj) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<BoolVtFn>(vt[ByteOffset / sizeof(uintptr_t)])(obj);
}

template <size_t ByteOffset>
inline uint8_t s9d_call_vt_bool2(const void* obj, const void* arg1) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<BoolVt2Fn>(vt[ByteOffset / sizeof(uintptr_t)])(obj, arg1);
}

template <size_t ByteOffset>
inline void* s9d_call_vt_ptr(void* obj) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<PtrVtFn>(vt[ByteOffset / sizeof(uintptr_t)])(obj);
}

template <size_t ByteOffset>
inline const void* s9d_call_vt_cptr(const void* obj) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<ConstPtrVtFn>(vt[ByteOffset / sizeof(uintptr_t)])(obj);
}

inline bool s9d_call_is_valid_devirt(const void* obj, size_t vt_byte_off) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    const uintptr_t fn = vt[vt_byte_off / sizeof(uintptr_t)];
    if (fn == g_s9d.va_fn_ret_true && fn != 0u) {
        return true;
    }
    if (fn == g_s9d.va_fn_ret_false && fn != 0u) {
        return false;
    }
    return reinterpret_cast<BoolVtFn>(fn)(obj) != 0u;
}

// Resolve handle in CEntityPool<T> with exact 24-bit index + handle tag verification.
template <size_t HandleTagOff>
inline uint8_t* s9d_resolve_pool_entity(
    const uint8_t* pool,
    uint32_t       handle,
    uint8_t*       null_sentinel) noexcept
{
    if (pool != nullptr) {
        const uint32_t idx = handle & 0xFFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + s9d_rva::kPoolCapOff);
        if (idx < cap) {
            const auto* slots = *reinterpret_cast<const uint8_t* const*>(pool + s9d_rva::kPoolSlotsOff);
            uint8_t* ent = *reinterpret_cast<uint8_t* const*>(
                slots + static_cast<size_t>(idx) * 16u + 8u);
            if (ent != nullptr &&
                *reinterpret_cast<const uint32_t*>(ent + HandleTagOff) == handle) {
                return ent;
            }
        }
    }
    return null_sentinel;
}

// Inline 0x010b2c00: active 40-byte entity slot inside CShipGraphics
inline uint8_t* s9d_get_ship_gfx_active_slot(uint8_t* self) noexcept {
    const int32_t last = *reinterpret_cast<const int32_t*>(self + 0x54u) - 1;
    int32_t idx = *reinterpret_cast<const int32_t*>(self + 0x38u);
    if (idx < 0) {
        idx = 0;
    } else if (idx > last) {
        idx = last;
    }
    uint8_t* const slots = *reinterpret_cast<uint8_t* const*>(self + 0x48u);
    return slots + static_cast<intptr_t>(idx) * static_cast<intptr_t>(s9d_rva::kShipEntitySlotStride);
}

// Inline 0x010ae3e0 (CShipGraphics::vt[2]) with vtable check for subclass safety
inline uint8_t* s9d_get_ship_gfx_pdx_entity(uint8_t* self) noexcept {
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(self);
    if (vt == g_s9d.va_vtable_ship_gfx && vt != 0u) {
        uint8_t* const slot = s9d_get_ship_gfx_active_slot(self);
        return *reinterpret_cast<uint8_t* const*>(slot + 8u);
    }
    return static_cast<uint8_t*>(s9d_call_vt_ptr<0x10>(self));
}

// Inline 0x010ae650: returns true iff ship death fade animation is still active
inline bool s9d_is_ship_gfx_death_fading(const uint8_t* self) noexcept {
    if (self[0x21u] == 0u) {
        return false;
    }
    const float dur = *reinterpret_cast<const float*>(self + 0x234u);
    if (!(dur > 0.0f)) {
        return false;
    }
    const float elapsed = *reinterpret_cast<const float*>(self + 0x238u);
    return (dur >= elapsed);
}

// Devirtualized (CShip + 0x20)->vt[+0x08] (`GetCoord()`)
inline const uint8_t* s9d_get_ship_coord(const uint8_t* ship) noexcept {
    const uint8_t* const sub20 = ship + 0x20u;
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(sub20);
    const uintptr_t fn = vt[0x08u / sizeof(uintptr_t)];
    if (fn == g_s9d.va_fn_ship_get_coord && fn != 0u) {
        return ship + 0xaa8u; // 0x20 + 0xa88
    }
    return static_cast<const uint8_t*>(reinterpret_cast<ConstPtrVtFn>(fn)(sub20));
}

// Fast 0x010b54c0 (`CShip::ShouldRenderInViewedSystem`): tests inline +0x510 bitmask
// BEFORE making the virtual `(ship + 0x40)->vt[+0x80]` system lookup call!
inline bool s9d_ship_should_render_in_sys(const uint8_t* ship, int32_t viewed_sys_h) noexcept {
    if (viewed_sys_h == -1) {
        return false;
    }
    const uint32_t flags_510 = *reinterpret_cast<const uint32_t*>(ship + 0x510u);
    if (((flags_510 >> 11u) & 1u) == 0u || ((flags_510 >> 8u) & 1u) != 0u) {
        return false;
    }
    const uint8_t* const sub40 = ship + 0x40u;
    const auto* sys_obj = static_cast<const uint8_t*>(s9d_call_vt_cptr<0x80>(sub40));
    return (*reinterpret_cast<const int32_t*>(sys_obj + 0x08u) == viewed_sys_h);
}

// All 8 civilian work-beam leaf order IDs checked across 0x010b1414..0x010b1920
inline bool s9d_is_work_beam_order_id(uint32_t order_type_id) noexcept {
    switch (order_type_id) {
        case 0x395du:
        case 0x2ee2u:
        case 0x2d19u:
        case 0x3030u:
        case 0x3d79u:
        case 0x3334u:
        case 0x3335u:
        case 0x45b7u:
            return true;
        default:
            return false;
    }
}

void s9d_populate_fleet_order_cache(const uint8_t* fleet, S9DFleetOrderCache& out) noexcept {
    out.fleet                 = fleet;
    out.fleet_valid           = s9d_call_is_valid_devirt(fleet + 0x18u, 0x20u);
    out.fleet_hidden_bit5     = ((*reinterpret_cast<const uint32_t*>(fleet + 0x1268u) >> 5u) & 1u) != 0u;
    out.has_special_order_120 = false;
    out.may_need_mia_fx       = false;
    out.may_need_work_beam_fx = false;

    if (!out.fleet_valid) {
        return;
    }

    const uint8_t* const top_ord = *reinterpret_cast<const uint8_t* const*>(fleet + 0x2c8u);
    const bool top_active = (top_ord != nullptr) && (s9d_call_vt_bool<0x38>(top_ord) != 0u);
    if (top_active) {
        out.has_special_order_120 = (s9d_call_vt_bool<0x120>(top_ord) != 0u);
    }

    const uint32_t mia_state = *reinterpret_cast<const uint32_t*>(fleet + 0x690u);
    const uint32_t top_type  = top_ord ? *reinterpret_cast<const uint32_t*>(top_ord + 0x18u) : 0u;
    out.may_need_mia_fx =
        (mia_state <= 1u) ||
        (out.has_special_order_120 && (top_type == 0x3c34u || top_type == 0x4294u));

    if (top_ord != nullptr) {
        const uint8_t* leaf = top_ord;
        bool exceeded_bound = false;
        for (uint32_t depth = 0; depth < 16u; ++depth) {
            const uint8_t* const next = *reinterpret_cast<const uint8_t* const*>(leaf + 0x08u);
            if (next == nullptr || s9d_call_vt_bool<0x38>(next) == 0u) {
                break;
            }
            leaf = next;
            if (depth == 15u) {
                exceeded_bound = true;
            }
        }
        const uint32_t leaf_type = *reinterpret_cast<const uint32_t*>(leaf + 0x18u);
        out.may_need_work_beam_fx = exceeded_bound || s9d_is_work_beam_order_id(leaf_type);
    }
}

// ============================================================================
// Window & 16ms-Throttled Foreground Input Detection (Zero Background Wakeups!)
// ============================================================================
bool s9d_read_window_active() noexcept {
    if (!g_s9d.exe_base) {
        return true;
    }
    const auto* gfx = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kGraphicsPtr);
    if (gfx != nullptr && gfx[s9d_rva::kGraphicsActiveOff] == 0u) {
        return false;
    }

    const auto* sdl_dev = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kSdlVideoDevicePtr);
    if (sdl_dev != nullptr) {
        const auto* sdl_win = *reinterpret_cast<const uint8_t* const*>(
            sdl_dev + kSdlDevWindowsOff);
        if (sdl_win != nullptr) {
            const uint32_t flags = *reinterpret_cast<const uint32_t*>(
                sdl_win + kSdlWinFlagsOff);
            if ((flags & 0x40u) != 0u) { // SDL_WINDOW_MINIMIZED
                return false;
            }
            const auto* drv = *reinterpret_cast<const uint8_t* const*>(
                sdl_win + kSdlWinDriverDataOff);
            if (drv != nullptr) {
                const HWND hwnd = *reinterpret_cast<const HWND*>(drv + kSdlWinDataHwndOff);
                if (hwnd != nullptr) {
                    g_s9d.main_hwnd = hwnd;
                    const uint64_t now_ms = GetTickCount64();
                    if (g_s9d.last_iconic_poll_ms == 0ULL ||
                        (now_ms - g_s9d.last_iconic_poll_ms) >= 16ULL) {
                        g_s9d.last_iconic_poll_ms = now_ms;
                        g_s9d.cached_is_iconic    = (IsIconic(hwnd) != 0);
                    }
                    if (g_s9d.cached_is_iconic) {
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

bool s9d_is_window_focused_or_cursor_inside(POINT* out_pt) noexcept {
    const HWND hwnd = g_s9d.main_hwnd;
    if (!hwnd) {
        return false;
    }
    if (GetForegroundWindow() == hwnd) {
        if (out_pt) {
            GetCursorPos(out_pt);
        }
        return true;
    }
    POINT pt{};
    if (GetCursorPos(&pt)) {
        if (out_pt) {
            *out_pt = pt;
        }
        RECT rc{};
        if (GetWindowRect(hwnd, &rc) &&
            pt.x >= rc.left && pt.x < rc.right &&
            pt.y >= rc.top  && pt.y < rc.bottom) {
            return true;
        }
    }
    return false;
}

bool s9d_check_user_input_active() noexcept {
    const uint64_t now_ms = GetTickCount64();
    if (g_s9d.last_input_poll_ms != 0ULL && (now_ms - g_s9d.last_input_poll_ms) < 16ULL) {
        return g_s9d.cached_input_active;
    }
    g_s9d.last_input_poll_ms = now_ms;

    POINT pt{};
    if (!s9d_is_window_focused_or_cursor_inside(&pt)) {
        g_s9d.cached_input_active = false;
        return false;
    }

    if (!g_s9d.cursor_initialized) {
        g_s9d.last_cursor_pos    = pt;
        g_s9d.cursor_initialized = true;
    } else if (pt.x != g_s9d.last_cursor_pos.x || pt.y != g_s9d.last_cursor_pos.y) {
        g_s9d.last_cursor_pos     = pt;
        g_s9d.cached_input_active = true;
        return true;
    }

    if ((GetQueueStatus(QS_INPUT | QS_HOTKEY) & 0xFFFFu) != 0u) {
        g_s9d.cached_input_active = true;
        return true;
    }

    if (g_s9d.main_hwnd && GetForegroundWindow() == g_s9d.main_hwnd) {
        static constexpr int kWatchKeys[] = {
            VK_LBUTTON, VK_RBUTTON, VK_MBUTTON,
            VK_SPACE, VK_ESCAPE, VK_RETURN, VK_TAB,
            'W', 'A', 'S', 'D', 'Q', 'E',
            VK_UP, VK_DOWN, VK_LEFT, VK_RIGHT,
            VK_OEM_PLUS, VK_OEM_MINUS, VK_ADD, VK_SUBTRACT
        };
        for (int vk : kWatchKeys) {
            if ((GetAsyncKeyState(vk) & 0x8000) != 0) {
                g_s9d.cached_input_active = true;
                return true;
            }
        }
    }

    g_s9d.cached_input_active = false;
    return false;
}

// ============================================================================
// Rare New-Ship Spawn Helper (noinline to keep hot frame stack < 128 B!)
// ============================================================================
__declspec(noinline) void s9d_spawn_new_ship_graphics(
    uint8_t* mgr,
    uint8_t* ship,
    float    inv_fixed_scale)
{
    alignas(16) uint8_t tmp_buf[s9d_rva::kTrailEffectStride]; // max(0x2e0, 0xe50)

    void* const built_ship = g_s9d.fn_ship_gfx_ctor(tmp_buf, ship, mgr);
    const int32_t old_ship_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x14u);
    g_s9d.fn_mgr_insert_ship_gfx(mgr, old_ship_cnt, built_ship);
    g_s9d.fn_ship_gfx_field_dtor(tmp_buf);

    void* const built_trail = g_s9d.fn_trail_ctor(tmp_buf);
    const int32_t old_trail_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x2cu);
    g_s9d.fn_mgr_insert_trail(mgr + 0x18u, old_trail_cnt, built_trail);

    const int32_t new_ship_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x14u);
    const int32_t assigned_idx = new_ship_cnt - 1;
    *reinterpret_cast<int32_t*>(ship + 0x100cu) = assigned_idx;

    uint8_t* const ships_base = *reinterpret_cast<uint8_t* const*>(mgr + 0x08u);
    const auto* heading_fp = static_cast<const int64_t*>(s9d_call_vt_cptr<0x10>(ship + 0x20u));
    const float heading_rad = static_cast<float>(*heading_fp) / inv_fixed_scale;
    // Matches 0x010b60b8: [ships_base + new_ship_cnt * 0x2e0 - 0x1d0] == &ships[assigned_idx] + 0x110
    *reinterpret_cast<float*>(
        ships_base + static_cast<size_t>(assigned_idx) * s9d_rva::kShipGraphicsStride + 0x110u) =
        heading_rad;
}

// ============================================================================
// Part B2/B3 Accelerated CShipGraphics Transform & Update Fast Paths
// ============================================================================
void s9d_ship_gfx_transform_fast(
    uint8_t*                  self,
    float                     raw_dt_sim,
    void*                     scene_gfx,
    uint8_t*                  ship,
    uint8_t*                  fleet,
    bool                      ship_valid,
    bool                      should_render_in_sys,
    const S9DFleetOrderCache* fleet_info)
{
    int32_t want_38 = 0;
    if (self[0x21u] == 0u && ship_valid) {
        const int32_t eb0 = *reinterpret_cast<const int32_t*>(ship + 0xeb0u);
        if (eb0 == 1 || (eb0 != 0 && *reinterpret_cast<const int64_t*>(ship + 0x1318u) > 0)) {
            want_38 = 1;
        }
    }

    const int32_t cur_38 = *reinterpret_cast<const int32_t*>(self + 0x38u);
    if (!ship_valid || fleet == nullptr || want_38 != cur_38 || cur_38 == 1 || !should_render_in_sys) {
        g_s9d.orig_ship_gfx_transform(self, raw_dt_sim, scene_gfx);
        return;
    }

    ++g_s9d.transform_fast_calls;

    bool game_paused = g_s9d.frame_ctx.active ? g_s9d.frame_ctx.game_paused : false;
    if (!g_s9d.frame_ctx.active && g_s9d.exe_base) {
        const auto* idler = *reinterpret_cast<const uint8_t* const*>(
            g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
        game_paused = (idler != nullptr && idler[s9d_rva::kIdlerGamePausedOff] != 0u);
    }
    const float dt_eff = game_paused ? 0.0f : raw_dt_sim;

    const bool ship_in_sys = (s9d_call_vt_bool<0x70>(ship + 0x20u) != 0u);
    const bool fleet_valid = fleet_info
        ? fleet_info->fleet_valid
        : s9d_call_is_valid_devirt(fleet + 0x18u, 0x20u);

    if (ship_in_sys && fleet_valid) {
        g_s9d.fn_ensure_entities(self, ship, fleet, 2);
        g_s9d.fn_update_pose(self, ship, fleet, 2, dt_eff, scene_gfx);
    }

    // Dissolve / hull-damage uniform [self + 0x264] (0x010ae9b2..0x010aea9f)
    const float death_dur = *reinterpret_cast<const float*>(self + 0x234u);
    float next_264 = 0.0f;
    if (!(0.0f < death_dur)) {
        int64_t ratio_fp = 0;
        g_s9d.fn_calc_hull_ratio(&ratio_fp, ship + 0xb00u, ship + 0xfb8u);
        if (ratio_fp < 0) {
            ratio_fp = 0;
        } else if (ratio_fp > 100000LL) {
            ratio_fp = 100000LL;
        }
        const float target = 1.0f - (static_cast<float>(ratio_fp) / 100000.0f);
        float cur = *reinterpret_cast<const float*>(self + 0x264u);
        if (0.0f > cur) {
            cur = 0.0f;
        }
        cur += dt_eff;
        next_264 = (target <= cur) ? target : cur;
    }
    *reinterpret_cast<float*>(self + 0x264u) = next_264;

    uint8_t* const slot    = s9d_get_ship_gfx_active_slot(self);
    uint8_t* const pdx_ent = *reinterpret_cast<uint8_t* const*>(slot + 8u);
    if (pdx_ent != nullptr) {
        *reinterpret_cast<float*>(self + 0x260u) =
            static_cast<float>(*reinterpret_cast<const int64_t*>(ship + 0x1318u)) / 100000.0f;
        uint8_t* const col_src = g_s9d.fn_get_ship_color_src(ship);
        g_s9d.fn_copy_color_uniforms(self + 0x26cu, col_src + 0x2bcu);
        *reinterpret_cast<float*>(self + 0x268u) = 0.0f;
        g_s9d.fn_apply_shader(self, ship, pdx_ent);
    }
}

uint8_t s9d_ship_gfx_update_fast(
    uint8_t* self,
    float    dt_sim,
    float    dt_real,
    void*    scene_gfx,
    void*    view_ctx)
{
    if (!g_s9d.exe_base) {
        return g_s9d.orig_ship_gfx_update(self, dt_sim, dt_real, scene_gfx, view_ctx);
    }

    // Rare debug cvar fallback (0x0339a825 wireframe raycast / 0x0339a826 dissolve override)
    if (*reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugRaycastDrawByte) != 0u ||
        *reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugDissolveOverrideByte) != 0u) {
        return g_s9d.orig_ship_gfx_update(self, dt_sim, dt_real, scene_gfx, view_ctx);
    }

    ++g_s9d.ship_gfx_updates;

    const bool in_sys_view = g_s9d.frame_ctx.active
        ? g_s9d.frame_ctx.in_sys_view
        : (s9d_call_vt_bool<0x08>(view_ctx) != 0u);
    uint8_t not_visible_bl = in_sys_view ? 0u : 1u;

    const auto* ship_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kShipPoolPtr);
    auto* null_ship = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullShipPtr);
    const uint32_t ship_h = *reinterpret_cast<const uint32_t*>(self + 0x1cu);
    uint8_t* const ship = s9d_resolve_pool_entity<0x18u>(ship_pool, ship_h, null_ship);

    uint8_t* const pdx_entity = s9d_get_ship_gfx_pdx_entity(self);

    const bool ship_valid = (ship != null_ship)
        ? s9d_call_is_valid_devirt(ship, 0x20u)
        : (ship != nullptr && s9d_call_is_valid_devirt(ship, 0x20u));
    const bool ship_in_sys = ship_valid && (s9d_call_vt_bool<0x70>(ship + 0x20u) != 0u);

    const auto* fleet_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kFleetPoolPtr);
    auto* null_fleet = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullFleetPtr);
    const uint32_t fleet_h = *reinterpret_cast<const uint32_t*>(ship + 0xa58u);
    uint8_t* const fleet = s9d_resolve_pool_entity<0x30u>(fleet_pool, fleet_h, null_fleet);

    S9DFleetOrderCache local_fleet_cache{};
    const S9DFleetOrderCache* fleet_info = nullptr;
    if (g_s9d.frame_ctx.active) {
        if (g_s9d.frame_ctx.fleet_cache.fleet != fleet) {
            s9d_populate_fleet_order_cache(fleet, g_s9d.frame_ctx.fleet_cache);
        }
        fleet_info = &g_s9d.frame_ctx.fleet_cache;
    } else {
        s9d_populate_fleet_order_cache(fleet, local_fleet_cache);
        fleet_info = &local_fleet_cache;
    }

    int32_t viewed_sys_h = -1;
    if (g_s9d.frame_ctx.active) {
        viewed_sys_h = g_s9d.frame_ctx.viewed_sys_h;
    } else {
        const auto* idler = *reinterpret_cast<const uint8_t* const*>(
            g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
        if (idler != nullptr) {
            viewed_sys_h = *reinterpret_cast<const int32_t*>(idler + s9d_rva::kIdlerViewedSysOff);
        }
    }
    const bool should_render_in_sys = s9d_ship_should_render_in_sys(ship, viewed_sys_h);

    // Exact match to 0x010afeb9..0x010afee2: only flips `not_visible_bl` when BOTH
    // `ship_valid` AND `ship_in_sys` are true!
    if (not_visible_bl == 0u && ship_valid && ship_in_sys) {
        bool should_show = false;
        if (g_s9d.frame_ctx.active) {
            if (viewed_sys_h != -1 &&
                g_s9d.frame_ctx.viewed_galobj_valid &&
                should_render_in_sys &&
                !fleet_info->fleet_hidden_bit5) {
                const uint8_t* const coord = s9d_get_ship_coord(ship);
                if (*reinterpret_cast<const uint32_t*>(coord + 0x20u) ==
                    g_s9d.frame_ctx.viewed_galobj_handle) {
                    if (g_s9d.frame_ctx.is_observer_mode) {
                        should_show = true;
                    } else {
                        should_show = (g_s9d.fn_mgr_should_show_ship(nullptr, ship) != 0u);
                    }
                }
            }
        } else {
            should_show = (g_s9d.fn_mgr_should_show_ship(nullptr, ship) != 0u);
        }
        not_visible_bl = should_show ? 0u : 1u;
    }

    const bool has_override =
        (*reinterpret_cast<const int32_t*>(self + 0x1e8u) != 0) || (self[0x1ecu] != 0u);
    const bool hide_ship = has_override ? false : (not_visible_bl != 0u);

    // O(N) two-pointer CShieldHitEffect (`0xa0` B) update & compaction (0x010aff12..0x010b0003)
    bool any_shield_hit_60 = false;
    const int32_t hit_cnt = *reinterpret_cast<const int32_t*>(self + 0x1b4u);
    if (hit_cnt > 0) {
        uint8_t* const hit_data = *reinterpret_cast<uint8_t* const*>(self + 0x1a8u);
        S9DShieldHitMetrics hm{};
        s9d_compact_shield_hits_pure(
            self + 0x1a0u,
            hit_data,
            hit_cnt,
            hide_ship,
            dt_real,
            scene_gfx,
            self,
            g_s9d.fn_shield_hit_update,
            g_s9d.fn_shield_hit_release,
            g_s9d.fn_shield_hit_move,
            g_s9d.fn_shield_hit_rem_range,
            &any_shield_hit_60,
            &hm);
        g_s9d.shield_hits_scanned     += hm.scanned;
        g_s9d.shield_hits_expired     += hm.expired;
        g_s9d.shield_hits_moves_saved += hm.moves_saved;
    }

    *reinterpret_cast<float*>(self + 0x22cu) += dt_real;
    if (*reinterpret_cast<const int32_t*>(self + 0x1ccu) > 0) {
        any_shield_hit_60 = true;
    }

    if (hide_ship) {
        return 0u;
    }

    if (*reinterpret_cast<const int32_t*>(self + 0x1e8u) != 0) {
        g_s9d.fn_sync_override(self, fleet);
    }

    if (fleet_info->has_special_order_120) {
        const uint8_t* const top_ord = *reinterpret_cast<const uint8_t* const*>(fleet + 0x2c8u);
        if (top_ord != nullptr && s9d_call_vt_bool2<0x130>(top_ord, fleet) != 0u) {
            if (g_s9d.fn_order_special(self, ship, fleet, pdx_entity, dt_real) != 0u) {
                return 1u;
            }
        }
    }
    if (self[0x1ecu] != 0u && *reinterpret_cast<const int32_t*>(self + 0x1e8u) == 0) {
        self[0x1ecu] = 0u;
        *reinterpret_cast<int32_t*>(self + 0x1f0u) = 0;
    }

    // Active death-fade tail (0x010b013a..0x010b0150 -> 0x010b059f..0x010b05f0)
    if (s9d_is_ship_gfx_death_fading(self)) {
        *reinterpret_cast<float*>(self + 0x238u) += dt_real;
        const float neg_elapsed = -(*reinterpret_cast<const float*>(self + 0x238u));
        *reinterpret_cast<float*>(self + 0x264u) =
            neg_elapsed / (*reinterpret_cast<const float*>(self + 0x234u));
        g_s9d.fn_apply_shader(self, ship, pdx_entity);
        if (self[0x208u] != 0u) {
            g_s9d.fn_death_kinematic(self, dt_real, pdx_entity);
        }
        return 0u;
    }

    if (should_render_in_sys ||
        *reinterpret_cast<const int32_t*>(self + 0x1e8u) != 0 ||
        self[0x1ecu] != 0u) {
        s9d_ship_gfx_transform_fast(
            self,
            dt_sim,
            scene_gfx,
            ship,
            fleet,
            ship_valid,
            should_render_in_sys,
            fleet_info);
    }

    if (pdx_entity != nullptr) {
        // 1. Work-beam / special order effect (0x010b12d0)
        if (fleet_info->may_need_work_beam_fx ||
            *reinterpret_cast<void* const*>(self + 0x148u) != nullptr) {
            g_s9d.fn_update_jump_fx(self, ship, scene_gfx);
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        // 2. Aux effect slots +0x128 / +0x130 (0x010b1eb0 — inline 2-pointer check)
        if (*reinterpret_cast<void* const*>(self + 0x128u) != nullptr ||
            *reinterpret_cast<void* const*>(self + 0x130u) != nullptr) {
            if (*reinterpret_cast<void* const*>(self + 0x128u) != nullptr) {
                g_s9d.fn_gfx_release_handle(scene_gfx, self + 0x128u);
            }
            if (*reinterpret_cast<void* const*>(self + 0x130u) != nullptr) {
                g_s9d.fn_gfx_release_handle(scene_gfx, self + 0x130u);
            }
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        // 3. MIA / orbital-bombardment effect (0x010b44d0)
        if (fleet_info->may_need_mia_fx ||
            *reinterpret_cast<void* const*>(self + 0x140u) != nullptr) {
            g_s9d.fn_update_mia_fx(self, ship, scene_gfx);
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        // 4. Hull damage / explosion sub-effects (0x010b1f00)
        if (*reinterpret_cast<const int32_t*>(self + 0x16cu) > 0 ||
            *reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugSpawnDmgFxByte) != 0u) {
            g_s9d.fn_update_dmg_fx(self, dt_real, scene_gfx);
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        // 5. Ship aura component visuals (0x010b2130)
        if (*reinterpret_cast<const int32_t*>(ship + 0xde4u) > 0 ||
            *reinterpret_cast<const int32_t*>(self + 0x1e4u) > 0) {
            g_s9d.fn_update_aura_fx(self, ship, scene_gfx);
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        if (!ship_valid || !ship_in_sys) {
            if (g_s9d.fn_start_death_fade(
                    self,
                    dt_real,
                    ship,
                    pdx_entity,
                    any_shield_hit_60 ? 1u : 0u) == 0u) {
                return 0u;
            }
        }
    }

    return 1u;
}

// ============================================================================
// Installed Detour Entry Points (S9D1 .. S9D4)
// ============================================================================

// S9D1: CShipGraphicsManager::Update (0x010b5e80)
void __fastcall hk_ShipGraphicsMgrUpdate(
    void* mgr_p,
    float dt_real,
    float dt_sim,
    void* view_ctx)
{
    if (!g_s9d.enable_mgr_update || mgr_p == nullptr || view_ctx == nullptr || !g_s9d.exe_base) {
        g_s9d.orig_mgr_update(mgr_p, dt_real, dt_sim, view_ctx);
        return;
    }

    ++g_s9d.mgr_frames;
    auto* const mgr = static_cast<uint8_t*>(mgr_p);

    // Record real mid-tick render completion for Part A sub-tick deduplicator
    if (g_s9d.enable_subtick_dedup) {
        const uint8_t mid1 = *reinterpret_cast<const uint8_t*>(
            g_s9d.exe_base + s9d_rva::kInMidTickRenderFlag);
        const uint8_t mid2 = *reinterpret_cast<const uint8_t*>(
            g_s9d.exe_base + s9d_rva::kInMidTickRenderFlag2);
        const auto* gs = *reinterpret_cast<const uint8_t* const*>(
            g_s9d.exe_base + s9d_rva::kGameStatePtr);
        if (mid1 != 0u && mid2 != 0u && gs != nullptr) {
            const uint32_t cur_subtick = *reinterpret_cast<const uint32_t*>(
                gs + s9d_rva::kGameStateSubTickOff);
            const int64_t now = s9d_qpc_now();
            g_s9d.dedup_state.subtick_tracked     = true;
            g_s9d.dedup_state.tracked_subtick     = cur_subtick;
            g_s9d.dedup_state.rendered_in_subtick = true;
            g_s9d.dedup_state.last_render_qpc     = now;
        }
    }

    // Phase 1 (+0x38..+0x88): Orphaned/dying 3,664B CTrailEffect update & O(N) compaction
    const bool in_sys_view1 = (s9d_call_vt_bool<0x08>(view_ctx) != 0u);
    if (!in_sys_view1) {
        *reinterpret_cast<int32_t*>(mgr + 0x44u) = 0;
    } else {
        const int32_t dying_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x44u);
        if (dying_cnt > 0) {
            uint8_t* const dying_data = *reinterpret_cast<uint8_t* const*>(mgr + 0x38u);
            const float fade_thresh = *reinterpret_cast<const float*>(
                g_s9d.exe_base + s9d_rva::kTrailFadeStepFloat);
            S9DDyingTrailMetrics tm{};
            const int32_t new_cnt = s9d_compact_dying_trails_pure(
                dying_data,
                dying_cnt,
                dt_real,
                fade_thresh,
                g_s9d.fn_trail_update,
                g_s9d.fn_trail_assign,
                &tm);
            *reinterpret_cast<int32_t*>(mgr + 0x44u) = new_cnt;
            g_s9d.dying_trails_scanned      += tm.scanned;
            g_s9d.dying_trails_inline_timer += tm.inline_timer_hits;
            g_s9d.dying_trails_expired      += tm.expired;
            g_s9d.dying_trails_copies_saved += tm.copies_saved;
        }
    }

    // Phase 2 (+0x89..+0xe0): O(N) single-memmove timestamp window compaction
    const float cur_time = dt_real + *reinterpret_cast<const float*>(mgr + 0x80u);
    *reinterpret_cast<float*>(mgr + 0x80u) = cur_time;
    const int32_t ts_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x9cu);
    if (ts_cnt > 0) {
        float* const ts_data = *reinterpret_cast<float* const*>(mgr + 0x90u);
        const float window = *reinterpret_cast<const float*>(
            g_s9d.exe_base + s9d_rva::kMgrTimestampWindowFloat);
        const int32_t remain = s9d_compact_timestamps_pure(ts_data, ts_cnt, cur_time - window);
        if (remain != ts_cnt) {
            *reinterpret_cast<int32_t*>(mgr + 0x9cu) = remain;
            g_s9d.timestamps_compacted += static_cast<uint64_t>(ts_cnt - remain);
        }
    }

    // Phase 3 (+0xe1..+0xec): Fleet order / system beam effect pass
    g_s9d.fn_mgr_update_fleet_fx(mgr, dt_sim);

    // Build per-frame hoisted context for Phase 3b & Phase 4
    const bool in_sys_view2 = (s9d_call_vt_bool<0x08>(view_ctx) != 0u);
    auto* const gs = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kGameStatePtr);
    const auto* idler = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
    const auto* ship_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kShipPoolPtr);
    auto* const null_ship = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullShipPtr);

    S9DFrameContext prev_ctx = g_s9d.frame_ctx;
    g_s9d.frame_ctx = {};
    g_s9d.frame_ctx.active      = true;
    g_s9d.frame_ctx.in_sys_view = in_sys_view2;
    g_s9d.frame_ctx.game_paused = (idler != nullptr && idler[s9d_rva::kIdlerGamePausedOff] != 0u);

    if (idler != nullptr) {
        const int32_t vsys = *reinterpret_cast<const int32_t*>(
            idler + s9d_rva::kIdlerViewedSysOff);
        g_s9d.frame_ctx.viewed_sys_h = vsys;
        if (vsys != -1) {
            const auto* gal_pool = *reinterpret_cast<const uint8_t* const*>(
                g_s9d.exe_base + s9d_rva::kGalObjPoolPtr);
            auto* const null_gal = *reinterpret_cast<uint8_t* const*>(
                g_s9d.exe_base + s9d_rva::kNullGalObjPtr);
            uint8_t* const gal_obj = s9d_resolve_pool_entity<0x08u>(
                gal_pool, static_cast<uint32_t>(vsys), null_gal);
            if (gal_obj != nullptr) {
                g_s9d.frame_ctx.viewed_galobj_handle =
                    *reinterpret_cast<const uint32_t*>(gal_obj + 0x08u);
                g_s9d.frame_ctx.viewed_galobj_valid =
                    s9d_call_is_valid_devirt(gal_obj, 0x08u);
            }
        }
    }
    if (gs != nullptr && g_s9d.fn_get_observer_country != nullptr) {
        const uint8_t* const obs = g_s9d.fn_get_observer_country(gs);
        g_s9d.frame_ctx.is_observer_mode =
            (obs != nullptr) && !s9d_call_is_valid_devirt(obs + 0x18u, 0x08u);
    }

    // Phase 3b (+0xf8..+0x25b): Hoisted + devirtualized galaxy m_AllShips scan
    if (in_sys_view2 && gs != nullptr && g_s9d.frame_ctx.viewed_sys_h != -1) {
        auto* const spawn_guard = reinterpret_cast<uint8_t*>(
            g_s9d.exe_base + s9d_rva::kMgrSpawnGuardByte);
        const uint8_t saved_guard = *spawn_guard;
        *spawn_guard = 1u;

        const auto* all_ships = *reinterpret_cast<const uint32_t* const*>(
            gs + s9d_rva::kGameStateAllShipsDataOff);
        const int32_t num_ships = *reinterpret_cast<const int32_t*>(
            gs + s9d_rva::kGameStateAllShipsSizeOff);
        const float fixed_div = *reinterpret_cast<const float*>(
            g_s9d.exe_base + s9d_rva::kFixedDivisorFloat);
        const uint32_t target_sys_h = g_s9d.frame_ctx.viewed_galobj_handle;

        const auto* pool_slots = (ship_pool != nullptr)
            ? *reinterpret_cast<const uint8_t* const*>(ship_pool + s9d_rva::kPoolSlotsOff)
            : nullptr;
        const uint32_t pool_cap = (ship_pool != nullptr)
            ? *reinterpret_cast<const uint32_t*>(ship_pool + s9d_rva::kPoolCapOff)
            : 0u;

        for (int32_t i = 0; i < num_ships; ++i) {
            if (i + 12 < num_ships && pool_slots != nullptr) {
                const uint32_t pf_idx = all_ships[i + 12] & 0xFFFFFFu;
                if (pf_idx < pool_cap) {
                    _mm_prefetch(
                        reinterpret_cast<const char*>(pool_slots + static_cast<size_t>(pf_idx) * 16u),
                        _MM_HINT_T0);
                }
            }

            const uint32_t h = all_ships[i];
            uint8_t* ship = null_ship;
            if (pool_slots != nullptr) {
                const uint32_t idx = h & 0xFFFFFFu;
                if (idx < pool_cap) {
                    uint8_t* const cand = *reinterpret_cast<uint8_t* const*>(
                        pool_slots + static_cast<size_t>(idx) * 16u + 8u);
                    if (cand != nullptr &&
                        *reinterpret_cast<const uint32_t*>(cand + 0x18u) == h) {
                        ship = cand;
                    }
                }
            }

            if (ship == null_ship || ship == nullptr) {
                ++g_s9d.galaxy_ships_prefiltered;
                continue;
            }
            // Fast 1-cycle integer check before any virtual call: skip already-registered ships!
            if (*reinterpret_cast<const int32_t*>(ship + 0x100cu) >= 0) {
                ++g_s9d.galaxy_ships_prefiltered;
                continue;
            }
            if (!s9d_call_is_valid_devirt(ship, 0x20u)) {
                ++g_s9d.galaxy_ships_prefiltered;
                continue;
            }
            // Fast devirtualized coordinate system-handle check rejects 99.99% of galaxy ships!
            const uint8_t* const coord = s9d_get_ship_coord(ship);
            if (*reinterpret_cast<const uint32_t*>(coord + 0x20u) != target_sys_h) {
                ++g_s9d.galaxy_ships_prefiltered;
                continue;
            }

            if (g_s9d.fn_mgr_should_show_ship(mgr, ship) != 0u) {
                s9d_spawn_new_ship_graphics(mgr, ship, fixed_div);
            }
        }

        *spawn_guard = saved_guard;
    }

    // Phase 4 (+0x25c..+0x30d): Active system CShipGraphics (0x2e0 B) & CTrailEffect (0xe50 B) loop
    int32_t active_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x14u);
    void* const scene_gfx = mgr + 0x60u;

    for (int32_t i = 0; i < active_cnt; ++i) {
        uint8_t* const ships_base  = *reinterpret_cast<uint8_t* const*>(mgr + 0x08u);
        uint8_t* const trails_base = *reinterpret_cast<uint8_t* const*>(mgr + 0x20u);
        uint8_t* const ship_gfx =
            ships_base + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;

        if (i + 2 < active_cnt) {
            _mm_prefetch(
                reinterpret_cast<const char*>(
                    ships_base + static_cast<size_t>(i + 2) * s9d_rva::kShipGraphicsStride),
                _MM_HINT_T0);
            // Prefetch ONLY the hot +0xe00..+0xe4f control cache line of the 3.6 KB trail!
            _mm_prefetch(
                reinterpret_cast<const char*>(
                    trails_base + static_cast<size_t>(i + 2) * s9d_rva::kTrailEffectStride + 0xe00u),
                _MM_HINT_T0);
        }

        const uint8_t alive = g_s9d.enable_ship_gfx
            ? s9d_ship_gfx_update_fast(ship_gfx, dt_sim, dt_real, scene_gfx, view_ctx)
            : g_s9d.orig_ship_gfx_update(ship_gfx, dt_sim, dt_real, scene_gfx, view_ctx);

        if (alive == 0u) {
            if (!s9d_is_ship_gfx_death_fading(ship_gfx)) {
                g_s9d.fn_mgr_remove_ship_gfx(mgr, i);
                --i;
                --active_cnt;
            }
            continue;
        }

        const uint32_t ship_h = *reinterpret_cast<const uint32_t*>(ship_gfx + 0x1cu);
        uint8_t* const ship = s9d_resolve_pool_entity<0x18u>(ship_pool, ship_h, null_ship);
        const auto* design = static_cast<const uint8_t*>(s9d_call_vt_cptr<0x10>(ship + 0x518u));
        const auto* sec0   = *reinterpret_cast<const uint8_t* const*>(design + 0x20u);
        const auto* ssize  = *reinterpret_cast<const uint8_t* const*>(sec0 + 0x08u);

        if (s9d_call_is_valid_devirt(ssize, 0x08u) &&
            ((ssize[0x100u] >> 3u) & 1u) != 0u) {
            continue;
        }

        uint8_t* const trail =
            trails_base + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
        g_s9d.fn_trail_update(trail, ship_gfx, dt_real);
    }

    g_s9d.active_ships_updated += static_cast<uint64_t>(active_cnt > 0 ? active_cnt : 0);
    g_s9d.frame_ctx = prev_ctx;
}

// S9D2: CShipGraphics::Update (0x010afe00) — exact Win64 float XMM1/XMM2 + stack arg5 ABI
uint8_t __fastcall hk_ShipGraphicsUpdate(
    void* self,
    float dt_sim,
    float dt_real,
    void* scene_gfx,
    void* view_ctx)
{
    if (!g_s9d.enable_ship_gfx || self == nullptr || view_ctx == nullptr) {
        return g_s9d.orig_ship_gfx_update(self, dt_sim, dt_real, scene_gfx, view_ctx);
    }
    return s9d_ship_gfx_update_fast(
        static_cast<uint8_t*>(self),
        dt_sim,
        dt_real,
        scene_gfx,
        view_ctx);
}

// S9D3: CShipGraphics::UpdateTransform (0x010ae7f0) — exact Win64 float XMM1 ABI
void __fastcall hk_ShipGraphicsTransform(
    void* self_p,
    float dt_sim,
    void* scene_gfx)
{
    if (!g_s9d.enable_ship_gfx || self_p == nullptr || !g_s9d.exe_base) {
        g_s9d.orig_ship_gfx_transform(self_p, dt_sim, scene_gfx);
        return;
    }

    auto* const self = static_cast<uint8_t*>(self_p);
    const auto* ship_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kShipPoolPtr);
    auto* const null_ship = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullShipPtr);
    const uint32_t ship_h = *reinterpret_cast<const uint32_t*>(self + 0x1cu);
    uint8_t* const ship = s9d_resolve_pool_entity<0x18u>(ship_pool, ship_h, null_ship);
    const bool ship_valid = (ship != nullptr) && s9d_call_is_valid_devirt(ship, 0x20u);
    if (!ship_valid) {
        g_s9d.orig_ship_gfx_transform(self_p, dt_sim, scene_gfx);
        return;
    }

    const auto* fleet_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kFleetPoolPtr);
    auto* const null_fleet = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullFleetPtr);
    const uint32_t fleet_h = *reinterpret_cast<const uint32_t*>(ship + 0xa58u);
    uint8_t* const fleet = s9d_resolve_pool_entity<0x30u>(fleet_pool, fleet_h, null_fleet);

    const auto* idler = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
    const int32_t viewed_sys_h = idler
        ? *reinterpret_cast<const int32_t*>(idler + s9d_rva::kIdlerViewedSysOff)
        : -1;
    const bool should_render = s9d_ship_should_render_in_sys(ship, viewed_sys_h);

    s9d_ship_gfx_transform_fast(
        self,
        dt_sim,
        scene_gfx,
        ship,
        fleet,
        ship_valid,
        should_render,
        nullptr);
}

// S9D4: CShipGraphics::DestroyGraphics (0x010ae420) — elides 25,200+ null std::function releases
void __fastcall hk_ShipGraphicsDestroy(
    void* self_p,
    void* scene_gfx)
{
    if (!g_s9d.enable_ship_gfx || self_p == nullptr || !g_s9d.exe_base) {
        g_s9d.orig_ship_gfx_destroy(self_p, scene_gfx);
        return;
    }

    auto* const self = static_cast<uint8_t*>(self_p);

    // 1. Optional sorted registration ID removal (0x010ae43a..0x010ae4d0)
    const uint32_t reg_id = *reinterpret_cast<const uint32_t*>(self + 0x2d8u);
    if (reg_id != 0xFFFFFFFFu) {
        const auto* app_root = *reinterpret_cast<const uint8_t* const*>(
            g_s9d.exe_base + s9d_rva::kAppRootForDestroyPtr);
        if (app_root != nullptr) {
            const auto* p198 = *reinterpret_cast<const uint8_t* const*>(app_root + 0x198u);
            if (p198 != nullptr) {
                auto* const pa8 = *reinterpret_cast<uint8_t* const*>(p198 + 0xa8u);
                if (pa8 != nullptr) {
                    const int32_t cnt = *reinterpret_cast<const int32_t*>(pa8 + 0x5cu);
                    const auto* data = *reinterpret_cast<const uint32_t* const*>(pa8 + 0x50u);
                    if (cnt > 0 && data != nullptr) {
                        const uint32_t* const end = data + cnt;
                        const uint32_t* const lo  = std::lower_bound(data, end, reg_id);
                        const uint32_t* hi = lo;
                        while (hi != end && !(reg_id < *hi)) {
                            ++hi;
                        }
                        g_s9d.fn_carray_u32_rem_range(
                            pa8 + 0x48u,
                            static_cast<int32_t>(lo - data),
                            static_cast<int32_t>(hi - data));
                    } else {
                        g_s9d.fn_carray_u32_rem_range(pa8 + 0x48u, 0, 0);
                    }
                }
            }
        }
    }

    // 2. Release 3D meshes & turret sub-entities (0x010b2c40)
    g_s9d.fn_destroy_meshes(self, scene_gfx);

    // 3. Release +0x170 effect handle if active
    if (*reinterpret_cast<void* const*>(self + 0x170u) != nullptr) {
        g_s9d.fn_gfx_release_handle(scene_gfx, self + 0x170u);
    }

    // 4. Release & destroy CShieldHitEffect elements (0x010ae4f1..0x010ae568)
    int32_t hit_cnt = *reinterpret_cast<const int32_t*>(self + 0x1b4u);
    if (hit_cnt > 0) {
        uint8_t* const hit_data = *reinterpret_cast<uint8_t* const*>(self + 0x1a8u);
        for (int32_t i = 0; i < hit_cnt; ++i) {
            g_s9d.fn_shield_hit_release(
                hit_data + static_cast<size_t>(i) * s9d_rva::kShieldHitStride,
                scene_gfx);
        }
        hit_cnt = *reinterpret_cast<const int32_t*>(self + 0x1b4u);
        for (int32_t i = 0; i < hit_cnt; ++i) {
            uint8_t* const hit_data2 = *reinterpret_cast<uint8_t* const*>(self + 0x1a8u);
            void* const sub_obj = *reinterpret_cast<void* const*>(
                hit_data2 + static_cast<size_t>(i) * s9d_rva::kShieldHitStride + 8u);
            if (sub_obj != nullptr) {
                const auto* vt = *reinterpret_cast<const uintptr_t* const*>(sub_obj);
                reinterpret_cast<VirtualDeleteFn>(vt[0])(sub_obj, 1u);
            }
        }
    }
    *reinterpret_cast<int32_t*>(self + 0x1b4u) = 0;
    *reinterpret_cast<int32_t*>(self + 0x1ccu) = 0;

    // 5. Stop damage sub-effects (0x010ae56f..0x010ae5af)
    const int32_t dmg_cnt = *reinterpret_cast<const int32_t*>(self + 0x16cu);
    if (dmg_cnt > 0) {
        for (int32_t i = 0; i < dmg_cnt; ++i) {
            uint8_t* const dmg_data = *reinterpret_cast<uint8_t* const*>(self + 0x160u);
            g_s9d.fn_gfx_stop_handle(
                scene_gfx,
                dmg_data + static_cast<size_t>(i) * s9d_rva::kDamageFxStride + 0x10u);
        }
    }
    *reinterpret_cast<int32_t*>(self + 0x16cu) = 0;
    *reinterpret_cast<void**>(self + 0x30u)    = nullptr;

    // 6. Guarded release of +0x148, +0x128, +0x130, +0x138 (elides null std::function calls!)
    static constexpr size_t kAuxSlots[4] = { 0x148u, 0x128u, 0x130u, 0x138u };
    for (size_t off : kAuxSlots) {
        if (*reinterpret_cast<void* const*>(self + off) != nullptr) {
            g_s9d.fn_gfx_release_handle(scene_gfx, self + off);
        } else {
            ++g_s9d.destroy_null_releases_elided;
        }
    }
    *reinterpret_cast<void**>(self + 0x140u) = nullptr;
}

} // namespace

// ============================================================================
// Verification Table Accessor
// ============================================================================
size_t get_s9d_sys3d_render_verify_table(const S9DSys3dRenderVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kVerifyTable;
    }
    return sizeof(kVerifyTable) / sizeof(kVerifyTable[0]);
}

// ============================================================================
// Pure Testable Core Implementations
// ============================================================================
bool s9d_eval_subtick_dedup_pure(
    const S9DSubtickDedupInput& in,
    S9DSubtickDedupState&       st,
    S9DDedupReason*             out_reason) noexcept
{
    auto emit = [&](bool allow, S9DDedupReason why) noexcept -> bool {
        if (out_reason) {
            *out_reason = why;
        }
        return allow;
    };

    st.initialized = true;

    if (!in.enabled || !in.has_game_state || !in.has_idler) {
        return emit(true, S9DDedupReason::AllowedDisabledOrMissing);
    }

    if (!in.window_active) {
        st.was_minimized = true;
    } else if (st.was_minimized) {
        st.was_minimized         = false;
        st.input_grace_until_qpc = in.now_qpc + in.grace_qpc;
        st.rendered_in_subtick   = false;
        return emit(true, S9DDedupReason::AllowedRestoreOrSysSwitch);
    }

    if (in.exiting || in.paused) {
        st.rendered_in_subtick = false;
        return emit(true, S9DDedupReason::AllowedPausedOrExiting);
    }

    // Strictly target 3D Solar-System View (viewed_sys >= 0); Galaxy View is -1.
    // Fast O(1) pass-through in Galaxy View avoids 19-float matrix compares and preserves
    // sys_changed (-1 -> >=0) grace wakeup when entering a 3D Solar System.
    if (in.viewed_sys < 0) {
        st.last_viewed_sys     = in.viewed_sys;
        st.subtick_tracked     = false;
        st.rendered_in_subtick = false;
        return emit(true, S9DDedupReason::AllowedGalaxyView);
    }

    const bool sys_changed = (!st.cam_initialized) || (in.viewed_sys != st.last_viewed_sys);
    const bool cam_changed =
        (!st.cam_initialized) ||
        s9d_float_arr_changed(in.cam_vp,  st.last_vp,  16u, 1e-3f) ||
        s9d_float_arr_changed(in.cam_pos, st.last_pos,  3u, 1e-2f);

    if (sys_changed || cam_changed) {
        const bool was_init = st.cam_initialized;
        st.cam_initialized  = true;
        st.last_viewed_sys  = in.viewed_sys;
        std::memcpy(st.last_vp,  in.cam_vp,  sizeof(st.last_vp));
        std::memcpy(st.last_pos, in.cam_pos, sizeof(st.last_pos));
        if (in.grace_qpc > 0) {
            st.input_grace_until_qpc = in.now_qpc + in.grace_qpc;
        }
        st.rendered_in_subtick = false;
        return emit(
            true,
            (!was_init || sys_changed)
                ? S9DDedupReason::AllowedRestoreOrSysSwitch
                : S9DDedupReason::AllowedCameraMoved);
    }

    if (in.user_input_active) {
        if (in.grace_qpc > 0) {
            st.input_grace_until_qpc = in.now_qpc + in.grace_qpc;
        }
        st.rendered_in_subtick = false;
        return emit(true, S9DDedupReason::AllowedUserInput);
    }

    if (in.now_qpc < st.input_grace_until_qpc) {
        return emit(true, S9DDedupReason::AllowedInputGraceWindow);
    }

    // Track unique simulation sub-tick ([CGameState + 0x08])
    if (!st.subtick_tracked || in.subtick != st.tracked_subtick) {
        st.subtick_tracked        = true;
        st.tracked_subtick        = in.subtick;
        st.entry_frame_stamp_bits = in.frame_stamp_bits;
        st.rendered_in_subtick    = !in.has_frame_stamp;
        st.last_render_qpc        = in.now_qpc;
        return emit(true, S9DDedupReason::AllowedFirstInSubtick);
    }

    // Same sub-tick: confirm whether an actual frame rendered since sub-tick entry
    if (!st.rendered_in_subtick && in.has_frame_stamp) {
        if (in.frame_stamp_bits != st.entry_frame_stamp_bits) {
            st.rendered_in_subtick = true;
            if (st.last_render_qpc == 0) {
                st.last_render_qpc = in.now_qpc;
            }
        } else {
            // Earlier poll in this sub-tick did not render (e.g. <16.6ms); keep allowing!
            st.last_render_qpc = in.now_qpc;
            return emit(true, S9DDedupReason::AllowedFirstInSubtick);
        }
    }

    // Safety ceiling (default 250 ms = 4 Hz) so multi-second modded daily scripts still refresh UI
    if (in.max_dedup_qpc > 0 &&
        st.last_render_qpc > 0 &&
        (in.now_qpc - st.last_render_qpc) >= in.max_dedup_qpc) {
        st.entry_frame_stamp_bits = in.frame_stamp_bits;
        st.rendered_in_subtick    = !in.has_frame_stamp;
        st.last_render_qpc        = in.now_qpc;
        return emit(true, S9DDedupReason::AllowedSafetyFloor250Ms);
    }

    return emit(false, S9DDedupReason::SuppressedDuplicateSubtick);
}

int32_t s9d_compact_timestamps_pure(
    float*  timestamps,
    int32_t count,
    float   cutoff) noexcept
{
    if (!timestamps || count <= 0) {
        return 0;
    }
    int32_t drop = 0;
    // Exact IEEE-754 match to `comiss xmm0 (cutoff), [rax]; jbe break`:
    // continues dropping iff `cutoff > timestamps[drop]` (false on <= or NaN).
    while (drop < count && (cutoff > timestamps[drop])) {
        ++drop;
    }
    if (drop <= 0) {
        return count;
    }
    const int32_t remain = count - drop;
    if (remain > 0) {
        std::memmove(timestamps, timestamps + drop, static_cast<size_t>(remain) * sizeof(float));
    }
    return remain;
}

int32_t s9d_compact_dying_trails_pure(
    uint8_t*              dying_data,
    int32_t               count,
    float                 dt_real,
    float                 fade_step_thresh,
    S9DTrailUpdateFn      fn_update,
    S9DTrailAssignFn      fn_assign,
    S9DDyingTrailMetrics* out_metrics)
{
    if (!dying_data || count <= 0 || !fn_update || !fn_assign) {
        return 0;
    }

    S9DDyingTrailMetrics m{};

    auto eval_one = [&](uint8_t* trail) -> bool {
        ++m.scanned;
        const float cur_fade  = *reinterpret_cast<const float*>(trail + 0xe0cu);
        const float next_fade = dt_real + cur_fade;
        // Exact IEEE-754 match to 0x0151c0bd: `comiss fade_step_thresh, next_fade; jae return_1`
        if (fade_step_thresh >= next_fade) {
            *reinterpret_cast<float*>(trail + 0xe0cu) = next_fade;
            *reinterpret_cast<float*>(trail + 0xe10u) =
                dt_real + *reinterpret_cast<const float*>(trail + 0xe10u);
            ++m.inline_timer_hits;
            return true;
        }
        ++m.full_updates;
        return (fn_update(trail, nullptr, dt_real) != 0u);
    };

    int32_t lo = 0;
    int32_t hi = count;
    while (lo < hi) {
        uint8_t* const lo_ptr = dying_data + static_cast<size_t>(lo) * s9d_rva::kTrailEffectStride;
        if (eval_one(lo_ptr)) {
            ++lo;
            continue;
        }

        // Element at `lo` expired (vanilla would copy `hi - 1` into `lo` immediately,
        // even if `hi - 1 == lo` or `hi - 1` also expires on this exact frame!).
        ++m.expired;
        bool replaced = false;
        while (hi - 1 > lo) {
            --hi;
            uint8_t* const hi_ptr = dying_data + static_cast<size_t>(hi) * s9d_rva::kTrailEffectStride;
            if (eval_one(hi_ptr)) {
                fn_assign(lo_ptr, hi_ptr);
                ++m.assign_copies;
                replaced = true;
                break;
            }
            // `hi` also expired: vanilla copied `hi` into `lo` (3,664 B) and immediately
            // overwrote it on the next iteration!
            ++m.expired;
            ++m.copies_saved;
        }

        if (!replaced) {
            // `lo` was the last remaining element: vanilla copied `lo` onto itself (3,664 B)!
            --hi;
            ++m.copies_saved;
            break;
        }
        ++lo;
    }

    if (out_metrics) {
        *out_metrics = m;
    }
    return hi;
}

int32_t s9d_compact_shield_hits_pure(
    void*                     hit_array_hdr,
    uint8_t*                  hit_data,
    int32_t                   count,
    bool                      force_expire_all,
    float                     dt_real,
    void*                     scene_gfx,
    void*                     ship_gfx,
    S9DShieldHitUpdateFn      fn_update,
    S9DShieldHitReleaseFn     fn_release_fx,
    S9DShieldHitMoveAssignFn  fn_move_assign,
    S9DShieldHitRemoveRangeFn fn_remove_range,
    bool*                     out_any_flag60,
    S9DShieldHitMetrics*      out_metrics)
{
    if (out_any_flag60) {
        *out_any_flag60 = false;
    }
    if (!hit_data || count <= 0 || !fn_release_fx || !fn_move_assign || !fn_remove_range) {
        return 0;
    }

    S9DShieldHitMetrics m{};
    bool any_60 = false;

    auto eval_hit = [&](uint8_t* hit) -> bool {
        ++m.scanned;
        // Matches 0x010aff4e: `cmp byte ptr [r12 + 0x60], 0; cmovne r15d, 1` BEFORE `test cl, cl`!
        if (hit[0x60u] != 0u) {
            any_60 = true;
        }
        if (force_expire_all) {
            return false;
        }
        return fn_update && (fn_update(hit, dt_real, scene_gfx, ship_gfx) != 0u);
    };

    int32_t lo = 0;
    int32_t hi = count;
    while (lo < hi) {
        uint8_t* const lo_ptr = hit_data + static_cast<size_t>(lo) * s9d_rva::kShieldHitStride;
        if (eval_hit(lo_ptr)) {
            ++lo;
            continue;
        }

        fn_release_fx(lo_ptr, scene_gfx);
        ++m.expired;

        bool replaced = false;
        while (hi - 1 > lo) {
            --hi;
            uint8_t* const hi_ptr = hit_data + static_cast<size_t>(hi) * s9d_rva::kShieldHitStride;
            if (eval_hit(hi_ptr)) {
                fn_move_assign(lo_ptr, hi_ptr);
                ++m.move_assigns;
                replaced = true;
                break;
            }
            fn_release_fx(hi_ptr, scene_gfx);
            ++m.expired;
            ++m.moves_saved;
        }

        if (!replaced) {
            --hi;
            ++m.moves_saved;
            break;
        }
        ++lo;
    }

    if (hi < count) {
        // Single batch tail shrink [hi .. count): releases any non-moved owned `+0x08`
        // pointers in dead tail slots and updates `m_nSize = hi` in 1 call!
        fn_remove_range(hit_array_hdr, hi, count);
        ++m.batch_shrinks;
    }

    if (out_any_flag60) {
        *out_any_flag60 = any_60;
    }
    if (out_metrics) {
        *out_metrics = m;
    }
    return hi;
}

// ============================================================================
// Part A Public Entry Point: `s9d_should_allow_midtick_render()`
// ============================================================================
bool s9d_should_allow_midtick_render() noexcept {
    if (!g_s9d.enabled || !g_s9d.enable_subtick_dedup || !g_s9d.exe_base) {
        return true;
    }

    ++g_s9d.midtick_polls;

    const auto* gs = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kGameStatePtr);
    const auto* idler = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
    if (gs == nullptr || idler == nullptr) {
        ++g_s9d.midtick_allowed;
        return true;
    }

    const uint32_t cur_subtick = *reinterpret_cast<const uint32_t*>(
        gs + s9d_rva::kGameStateSubTickOff);
    const int32_t viewed_sys = *reinterpret_cast<const int32_t*>(
        idler + s9d_rva::kIdlerViewedSysOff);
    const uint8_t paused  = idler[s9d_rva::kIdlerGamePausedOff];
    const uint8_t exiting = idler[s9d_rva::kIdlerExitingOff];

    // 0.5 ms RDTSC fast-path when we ALREADY confirmed & suppressed this exact sub-tick
    if (g_s9d.suppress_cache_active &&
        viewed_sys >= 0 &&
        paused == 0u &&
        exiting == 0u &&
        cur_subtick == g_s9d.last_suppress_subtick) {
        const uint64_t tsc = __rdtsc();
        if ((tsc - g_s9d.last_suppress_tsc) < g_s9d.rdtsc_suppress_ttl) {
            ++g_s9d.midtick_rdtsc_fast_skips;
            ++g_s9d.midtick_suppressed_dup;
            return false;
        }
    }

    S9DSubtickDedupInput in{};
    in.now_qpc        = s9d_qpc_now();
    in.grace_qpc      = g_s9d.grace_qpc;
    in.max_dedup_qpc  = g_s9d.max_dedup_qpc;
    in.enabled        = true;
    in.window_active  = s9d_read_window_active();
    in.has_game_state = true;
    in.has_idler      = true;
    in.exiting        = (exiting != 0u);
    in.paused         = (paused != 0u);
    in.viewed_sys     = viewed_sys;
    in.subtick        = cur_subtick;

    const auto* gfx_master = *reinterpret_cast<const uint8_t* const*>(
        idler + s9d_rva::kIdlerGfxMasterCtxOff);
    if (gfx_master != nullptr) {
        in.has_frame_stamp  = true;
        in.frame_stamp_bits = *reinterpret_cast<const uint64_t*>(
            gfx_master + s9d_rva::kGfxMasterLastRenderSecOff);
    }

    std::memcpy(in.cam_vp,  idler + s9d_rva::kIdlerCamVpOff,  sizeof(in.cam_vp));
    std::memcpy(in.cam_pos, idler + s9d_rva::kIdlerCamPosOff, sizeof(in.cam_pos));

    if (in.window_active && !in.exiting && !in.paused && viewed_sys >= 0) {
        in.user_input_active = s9d_check_user_input_active();
    }

    S9DDedupReason reason = S9DDedupReason::AllowedDisabledOrMissing;
    const bool allow = s9d_eval_subtick_dedup_pure(in, g_s9d.dedup_state, &reason);

    if (allow) {
        g_s9d.suppress_cache_active = false;
        ++g_s9d.midtick_allowed;
        if (reason == S9DDedupReason::AllowedUserInput) {
            ++g_s9d.midtick_input_wakes;
        } else if (reason == S9DDedupReason::AllowedCameraMoved) {
            ++g_s9d.midtick_cam_wakes;
        } else if (reason == S9DDedupReason::AllowedSafetyFloor250Ms) {
            ++g_s9d.midtick_safety_floor_allows;
        }
    } else {
        g_s9d.suppress_cache_active = true;
        g_s9d.last_suppress_subtick = cur_subtick;
        g_s9d.last_suppress_tsc     = __rdtsc();
        ++g_s9d.midtick_suppressed_dup;
    }

    return allow;
}

// ============================================================================
// Telemetry Snapshot & Reset Helpers
// ============================================================================
S9DSys3dRenderStats get_s9d_sys3d_render_stats() noexcept {
    S9DSys3dRenderStats st{};
    st.enabled                      = g_s9d.enabled;
    st.installed                    = g_s9d.installed;
    st.subtick_dedup_enabled        = g_s9d.enable_subtick_dedup;
    st.mgr_update_enabled           = g_s9d.enable_mgr_update;
    st.ship_gfx_enabled             = g_s9d.enable_ship_gfx;
    st.hooks_ok                     = g_s9d.hooks_ok;
    st.hooks_failed                 = g_s9d.hooks_failed;

    st.midtick_polls                = g_s9d.midtick_polls;
    st.midtick_allowed              = g_s9d.midtick_allowed;
    st.midtick_suppressed_dup       = g_s9d.midtick_suppressed_dup;
    st.midtick_rdtsc_fast_skips     = g_s9d.midtick_rdtsc_fast_skips;
    st.midtick_input_wakes          = g_s9d.midtick_input_wakes;
    st.midtick_cam_wakes            = g_s9d.midtick_cam_wakes;
    st.midtick_safety_floor_allows  = g_s9d.midtick_safety_floor_allows;

    st.mgr_frames                   = g_s9d.mgr_frames;
    st.dying_trails_scanned         = g_s9d.dying_trails_scanned;
    st.dying_trails_inline_timer    = g_s9d.dying_trails_inline_timer;
    st.dying_trails_expired         = g_s9d.dying_trails_expired;
    st.dying_trails_copies_saved    = g_s9d.dying_trails_copies_saved;
    st.timestamps_compacted         = g_s9d.timestamps_compacted;
    st.galaxy_ships_prefiltered     = g_s9d.galaxy_ships_prefiltered;
    st.active_ships_updated         = g_s9d.active_ships_updated;

    st.ship_gfx_updates             = g_s9d.ship_gfx_updates;
    st.shield_hits_scanned          = g_s9d.shield_hits_scanned;
    st.shield_hits_expired          = g_s9d.shield_hits_expired;
    st.shield_hits_moves_saved      = g_s9d.shield_hits_moves_saved;
    st.sub_fx_noop_skips            = g_s9d.sub_fx_noop_skips;
    st.transform_fast_calls         = g_s9d.transform_fast_calls;
    st.destroy_null_releases_elided = g_s9d.destroy_null_releases_elided;

    st.verify_checks                = g_s9d.verify_checks.load(std::memory_order_relaxed);
    st.verify_mismatches            = g_s9d.verify_mismatches.load(std::memory_order_relaxed);
    return st;
}

void reset_s9d_sys3d_render_stats_for_test() noexcept {
    g_s9d.midtick_polls                = 0;
    g_s9d.midtick_allowed              = 0;
    g_s9d.midtick_suppressed_dup       = 0;
    g_s9d.midtick_rdtsc_fast_skips     = 0;
    g_s9d.midtick_input_wakes          = 0;
    g_s9d.midtick_cam_wakes            = 0;
    g_s9d.midtick_safety_floor_allows  = 0;

    g_s9d.mgr_frames                   = 0;
    g_s9d.dying_trails_scanned         = 0;
    g_s9d.dying_trails_inline_timer    = 0;
    g_s9d.dying_trails_expired         = 0;
    g_s9d.dying_trails_copies_saved    = 0;
    g_s9d.timestamps_compacted         = 0;
    g_s9d.galaxy_ships_prefiltered     = 0;
    g_s9d.active_ships_updated         = 0;

    g_s9d.ship_gfx_updates             = 0;
    g_s9d.shield_hits_scanned          = 0;
    g_s9d.shield_hits_expired          = 0;
    g_s9d.shield_hits_moves_saved      = 0;
    g_s9d.sub_fx_noop_skips            = 0;
    g_s9d.transform_fast_calls         = 0;
    g_s9d.destroy_null_releases_elided = 0;

    g_s9d.verify_checks.store(0, std::memory_order_relaxed);
    g_s9d.verify_mismatches.store(0, std::memory_order_relaxed);
    g_s9d.dedup_state           = {};
    g_s9d.suppress_cache_active = false;
}

// ============================================================================
// Stage 9D Lifecycle Entry Points (`init` / `shutdown` / `append_*_json`)
// ============================================================================
OptModuleResult init_s9d_sys3d_render(const MtContext& ctx) {
    OptModuleResult out{};
    out.name = "s9d_sys3d_render";

    g_s9d.enabled              = false;
    g_s9d.installed            = false;
    g_s9d.enable_subtick_dedup = false;
    g_s9d.enable_mgr_update    = false;
    g_s9d.enable_ship_gfx      = false;
    g_s9d.hooks_ok             = 0;
    g_s9d.hooks_failed         = 0;
    reset_s9d_sys3d_render_stats_for_test();

    const bool mod_on = mts_env_bool(L"MTS_OPT_S9D_SYS3D_RENDER", true);
    if (!mod_on) {
        std::snprintf(out.summary, sizeof(out.summary), "disabled (MTS_OPT_S9D_SYS3D_RENDER=0)");
        return out;
    }

    g_s9d.exe_base             = ctx.exe_base;
    g_s9d.log_fn               = ctx.log_fn;
    g_s9d.enabled              = true;
    g_s9d.enable_subtick_dedup = mts_env_bool(L"MTS_OPT_S9D_SUBTICK_DEDUP", true);
    g_s9d.enable_mgr_update    = mts_env_bool(L"MTS_OPT_S9D_MGR_UPDATE",    true);
    g_s9d.enable_ship_gfx      = mts_env_bool(L"MTS_OPT_S9D_SHIP_GFX",      true);

    int verify_cfg = mts_env_int(L"MTS_S9D_SYS3D_VERIFY", -1);
    if (verify_cfg < 0) {
        verify_cfg = mts_env_int(L"MTS_S9_COMBAT_VERIFY", 0);
    }
    g_s9d.verify_stride = (verify_cfg > 0) ? static_cast<uint32_t>(verify_cfg) : 0u;

    // Respect Issue #11 low-memory helper pool cap law (0 background threads spawned by S9D)
    (void)mts_cap_helper_pool_threads(1u);

    g_s9d.grace_ms = mts_env_int(L"MTS_S9D_INPUT_GRACE_MS", 250);
    if (g_s9d.grace_ms < 0)    g_s9d.grace_ms = 0;
    if (g_s9d.grace_ms > 2000) g_s9d.grace_ms = 2000;

    g_s9d.max_dedup_ms = mts_env_int(L"MTS_S9D_MAX_DEDUP_MS", 250);
    if (g_s9d.max_dedup_ms < 50)   g_s9d.max_dedup_ms = 50;
    if (g_s9d.max_dedup_ms > 2000) g_s9d.max_dedup_ms = 2000;

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_s9d.qpc_freq      = (freq.QuadPart > 0) ? freq.QuadPart : 10000000LL;
    g_s9d.grace_qpc     = (g_s9d.qpc_freq * g_s9d.grace_ms) / 1000LL;
    g_s9d.max_dedup_qpc = (g_s9d.qpc_freq * g_s9d.max_dedup_ms) / 1000LL;

    // Calibrate ~0.5 ms RDTSC TTL conservatively (~1.5M cycles @ 3 GHz)
    g_s9d.rdtsc_suppress_ttl = 1500000ULL;

    if (ctx.exe_base == 0u) {
        out.enabled   = true;
        out.installed = g_s9d.enable_subtick_dedup;
        std::snprintf(
            out.summary,
            sizeof(out.summary),
            "dedup=%d (no exe_base for binary detours)",
            g_s9d.enable_subtick_dedup ? 1 : 0);
        return out;
    }

    // Bind internal Stellaris v4.6.2 helpers
    const uintptr_t base = ctx.exe_base;
    g_s9d.fn_ship_gfx_ctor         = reinterpret_cast<ShipGraphicsCtorFn>(base + s9d_rva::kShipGraphicsCtor);
    g_s9d.fn_ship_gfx_field_dtor   = reinterpret_cast<ShipGraphicsFieldDtorFn>(base + s9d_rva::kShipGraphicsFieldDtor);
    g_s9d.fn_trail_ctor            = reinterpret_cast<TrailEffectCtorFn>(base + s9d_rva::kTrailEffectCtor);
    g_s9d.fn_trail_assign          = reinterpret_cast<S9DTrailAssignFn>(base + s9d_rva::kTrailEffectAssign);
    g_s9d.fn_trail_update          = reinterpret_cast<S9DTrailUpdateFn>(base + s9d_rva::kTrailEffectUpdate);
    g_s9d.fn_mgr_insert_ship_gfx   = reinterpret_cast<MgrInsertShipGfxAtFn>(base + s9d_rva::kMgrInsertShipGfxAt);
    g_s9d.fn_mgr_insert_trail      = reinterpret_cast<MgrInsertTrailAtFn>(base + s9d_rva::kMgrInsertTrailAt);
    g_s9d.fn_mgr_remove_ship_gfx   = reinterpret_cast<MgrRemoveShipGraphicsAtFn>(base + s9d_rva::kMgrRemoveShipGraphicsAt);
    g_s9d.fn_mgr_should_show_ship  = reinterpret_cast<MgrShouldShowShipInSysFn>(base + s9d_rva::kMgrShouldShowShipInSys);
    g_s9d.fn_mgr_update_fleet_fx   = reinterpret_cast<MgrUpdateFleetEffectsFn>(base + s9d_rva::kMgrUpdateFleetEffects);

    g_s9d.fn_shield_hit_update     = reinterpret_cast<S9DShieldHitUpdateFn>(base + s9d_rva::kShieldHitUpdateFx);
    g_s9d.fn_shield_hit_release    = reinterpret_cast<S9DShieldHitReleaseFn>(base + s9d_rva::kShieldHitReleaseFx);
    g_s9d.fn_shield_hit_move       = reinterpret_cast<S9DShieldHitMoveAssignFn>(base + s9d_rva::kShieldHitMoveAssign);
    g_s9d.fn_shield_hit_rem_range  = reinterpret_cast<S9DShieldHitRemoveRangeFn>(base + s9d_rva::kShieldHitRemoveRange);

    g_s9d.fn_sync_override         = reinterpret_cast<ShipGraphicsSyncOverrideFn>(base + s9d_rva::kShipGraphicsSyncOverride);
    g_s9d.fn_order_special         = reinterpret_cast<ShipGraphicsOrderSpecialFn>(base + s9d_rva::kShipGraphicsOrderSpecial);
    g_s9d.fn_apply_shader          = reinterpret_cast<ShipGraphicsApplyShaderFn>(base + s9d_rva::kShipGraphicsApplyShader);
    g_s9d.fn_death_kinematic       = reinterpret_cast<ShipGraphicsDeathKinFn>(base + s9d_rva::kShipGraphicsDeathKinematic);
    g_s9d.fn_update_jump_fx        = reinterpret_cast<ShipGraphicsSubFxFn>(base + s9d_rva::kShipGraphicsUpdateJumpFx);
    g_s9d.fn_update_dmg_fx         = reinterpret_cast<ShipGraphicsUpdateDmgFxFn>(base + s9d_rva::kShipGraphicsUpdateDmgFx);
    g_s9d.fn_update_mia_fx         = reinterpret_cast<ShipGraphicsSubFxFn>(base + s9d_rva::kShipGraphicsUpdateMiaFx);
    g_s9d.fn_update_aura_fx        = reinterpret_cast<ShipGraphicsSubFxFn>(base + s9d_rva::kShipGraphicsUpdateAuraFx);
    g_s9d.fn_start_death_fade      = reinterpret_cast<ShipGraphicsStartFadeFn>(base + s9d_rva::kShipGraphicsStartDeathFade);
    g_s9d.fn_ship_should_render    = reinterpret_cast<ShipShouldRenderInSysFn>(base + s9d_rva::kShipShouldRenderInSys);

    g_s9d.fn_ensure_entities       = reinterpret_cast<ShipGraphicsEnsureEntFn>(base + s9d_rva::kShipGraphicsEnsureEntities);
    g_s9d.fn_update_pose           = reinterpret_cast<ShipGraphicsUpdatePoseFn>(base + s9d_rva::kShipGraphicsUpdatePose);
    g_s9d.fn_calc_hull_ratio       = reinterpret_cast<CalcHullRatioFixedFn>(base + s9d_rva::kCalcHullRatioFixed);
    g_s9d.fn_get_ship_color_src    = reinterpret_cast<GetShipColorSourceFn>(base + s9d_rva::kGetShipColorSource);
    g_s9d.fn_copy_color_uniforms   = reinterpret_cast<CopyShipColorUniformsFn>(base + s9d_rva::kCopyShipColorUniforms);
    g_s9d.fn_destroy_meshes        = reinterpret_cast<ShipGraphicsDestroyMeshFn>(base + s9d_rva::kShipGraphicsDestroyMeshes);
    g_s9d.fn_gfx_release_handle    = reinterpret_cast<GfxEffectHandleFn>(base + s9d_rva::kGfxReleaseEffectHandle);
    g_s9d.fn_gfx_stop_handle       = reinterpret_cast<GfxEffectHandleFn>(base + s9d_rva::kGfxStopEffectHandle);
    g_s9d.fn_carray_u32_rem_range  = reinterpret_cast<CArrayU32RemoveRangeFn>(base + s9d_rva::kCArrayU32RemoveRange);
    g_s9d.fn_get_observer_country  = reinterpret_cast<GetObserverCountryFn>(base + s9d_rva::kGetObserverOrLocalCountry);

    g_s9d.va_fn_ret_true           = base + s9d_rva::kFnRetTrue;
    g_s9d.va_fn_ret_false          = base + s9d_rva::kFnRetFalse;
    g_s9d.va_fn_ship_get_coord     = base + s9d_rva::kFnShipGetCoordVt1;
    g_s9d.va_fn_ship_is_in_sys     = base + s9d_rva::kFnShipIsInSystemVt70;
    g_s9d.va_vtable_ship_gfx       = base + s9d_rva::kVtableShipGraphics;

    // Default fallback pointers before hook installation (in case a sub-toggle is off)
    g_s9d.orig_mgr_update          = reinterpret_cast<ShipGraphicsMgrUpdateFn>(base + s9d_rva::kShipGraphicsMgrUpdate);
    g_s9d.orig_ship_gfx_update     = reinterpret_cast<ShipGraphicsUpdateFn>(base + s9d_rva::kShipGraphicsUpdate);
    g_s9d.orig_ship_gfx_transform  = reinterpret_cast<ShipGraphicsTransformFn>(base + s9d_rva::kShipGraphicsTransform);
    g_s9d.orig_ship_gfx_destroy    = reinterpret_cast<ShipGraphicsDestroyFn>(base + s9d_rva::kShipGraphicsDestroy);

    uint32_t ok   = 0;
    uint32_t fail = 0;
    const HookTxMark tx = mts_hook_tx_begin();

    if (g_s9d.enable_ship_gfx) {
        if (mts_install_detour(
                "S9D2_ShipGraphicsUpdate",
                ctx.exe_base + s9d_rva::kShipGraphicsUpdate,
                reinterpret_cast<void*>(&hk_ShipGraphicsUpdate),
                reinterpret_cast<void**>(&g_s9d.orig_ship_gfx_update),
                kSigShipGraphicsUpdate,
                sizeof(kSigShipGraphicsUpdate))) {
            ++ok;
        } else {
            g_s9d.enable_ship_gfx = false;
            ++fail;
        }

        if (g_s9d.enable_ship_gfx) {
            if (mts_install_detour(
                    "S9D3_ShipGraphicsTransform",
                    ctx.exe_base + s9d_rva::kShipGraphicsTransform,
                    reinterpret_cast<void*>(&hk_ShipGraphicsTransform),
                    reinterpret_cast<void**>(&g_s9d.orig_ship_gfx_transform),
                    kSigShipGraphicsTransform,
                    sizeof(kSigShipGraphicsTransform))) {
                ++ok;
            } else {
                g_s9d.enable_ship_gfx = false;
                ++fail;
            }
        }

        if (g_s9d.enable_ship_gfx) {
            if (mts_install_detour(
                    "S9D4_ShipGraphicsDestroy",
                    ctx.exe_base + s9d_rva::kShipGraphicsDestroy,
                    reinterpret_cast<void*>(&hk_ShipGraphicsDestroy),
                    reinterpret_cast<void**>(&g_s9d.orig_ship_gfx_destroy),
                    kSigShipGraphicsDestroy,
                    sizeof(kSigShipGraphicsDestroy))) {
                ++ok;
            } else {
                ++fail;
            }
        }
    }

    if (g_s9d.enable_mgr_update) {
        if (mts_install_detour(
                "S9D1_ShipGraphicsMgrUpdate",
                ctx.exe_base + s9d_rva::kShipGraphicsMgrUpdate,
                reinterpret_cast<void*>(&hk_ShipGraphicsMgrUpdate),
                reinterpret_cast<void**>(&g_s9d.orig_mgr_update),
                kSigShipGraphicsMgrUpdate,
                sizeof(kSigShipGraphicsMgrUpdate))) {
            ++ok;
        } else {
            g_s9d.enable_mgr_update = false;
            ++fail;
        }
    }

    if (fail > 0u) {
        mts_hook_tx_rollback(tx);
        g_s9d.orig_mgr_update         = reinterpret_cast<ShipGraphicsMgrUpdateFn>(base + s9d_rva::kShipGraphicsMgrUpdate);
        g_s9d.orig_ship_gfx_update    = reinterpret_cast<ShipGraphicsUpdateFn>(base + s9d_rva::kShipGraphicsUpdate);
        g_s9d.orig_ship_gfx_transform = reinterpret_cast<ShipGraphicsTransformFn>(base + s9d_rva::kShipGraphicsTransform);
        g_s9d.orig_ship_gfx_destroy   = reinterpret_cast<ShipGraphicsDestroyFn>(base + s9d_rva::kShipGraphicsDestroy);
        g_s9d.enable_subtick_dedup    = false;
        g_s9d.enable_mgr_update       = false;
        g_s9d.enable_ship_gfx         = false;
        ok                            = 0u;
    }

    g_s9d.hooks_ok     = ok;
    g_s9d.hooks_failed = fail;
    g_s9d.installed    = (fail == 0u) && ((ok > 0u) || g_s9d.enable_subtick_dedup);

    out.enabled      = true;
    out.installed    = g_s9d.installed;
    out.hooks_ok     = ok;
    out.hooks_failed = fail;
    std::snprintf(
        out.summary,
        sizeof(out.summary),
        "hooks=%u/%u dedup=%d(grace=%dms,floor=%dms) mgr=%d shipgfx=%d",
        ok,
        ok + fail,
        g_s9d.enable_subtick_dedup ? 1 : 0,
        g_s9d.grace_ms,
        g_s9d.max_dedup_ms,
        g_s9d.enable_mgr_update ? 1 : 0,
        g_s9d.enable_ship_gfx ? 1 : 0);
    return out;
}

void shutdown_s9d_sys3d_render(bool /*process_terminating*/) {
    g_s9d.enabled               = false;
    g_s9d.installed             = false;
    g_s9d.enable_subtick_dedup  = false;
    g_s9d.enable_mgr_update     = false;
    g_s9d.enable_ship_gfx       = false;
    g_s9d.suppress_cache_active = false;
    g_s9d.frame_ctx             = {};
}

void append_s9d_sys3d_render_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!buf || !pos || *pos + 1 >= buf_cap) {
        return;
    }
    if (!g_s9d.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    const S9DSys3dRenderStats st = get_s9d_sys3d_render_stats();
    mts_json_appendf(
        buf,
        buf_cap,
        pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"subtick_dedup_enabled\": %s, "
        "\"mgr_update_enabled\": %s, "
        "\"ship_gfx_enabled\": %s, "
        "\"grace_ms\": %d, "
        "\"max_dedup_ms\": %d, "
        "\"midtick_polls\": %llu, "
        "\"midtick_allowed\": %llu, "
        "\"midtick_suppressed_dup\": %llu, "
        "\"midtick_rdtsc_fast_skips\": %llu, "
        "\"midtick_input_wakes\": %llu, "
        "\"midtick_cam_wakes\": %llu, "
        "\"midtick_safety_floor_allows\": %llu, "
        "\"mgr_frames\": %llu, "
        "\"dying_trails_scanned\": %llu, "
        "\"dying_trails_inline_timer\": %llu, "
        "\"dying_trails_expired\": %llu, "
        "\"dying_trails_copies_saved\": %llu, "
        "\"timestamps_compacted\": %llu, "
        "\"galaxy_ships_prefiltered\": %llu, "
        "\"active_ships_updated\": %llu, "
        "\"ship_gfx_updates\": %llu, "
        "\"shield_hits_scanned\": %llu, "
        "\"shield_hits_expired\": %llu, "
        "\"shield_hits_moves_saved\": %llu, "
        "\"sub_fx_noop_skips\": %llu, "
        "\"transform_fast_calls\": %llu, "
        "\"destroy_null_releases_elided\": %llu, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        st.installed ? "true" : "false",
        st.hooks_ok,
        st.hooks_failed,
        st.subtick_dedup_enabled ? "true" : "false",
        st.mgr_update_enabled ? "true" : "false",
        st.ship_gfx_enabled ? "true" : "false",
        g_s9d.grace_ms,
        g_s9d.max_dedup_ms,
        static_cast<unsigned long long>(st.midtick_polls),
        static_cast<unsigned long long>(st.midtick_allowed),
        static_cast<unsigned long long>(st.midtick_suppressed_dup),
        static_cast<unsigned long long>(st.midtick_rdtsc_fast_skips),
        static_cast<unsigned long long>(st.midtick_input_wakes),
        static_cast<unsigned long long>(st.midtick_cam_wakes),
        static_cast<unsigned long long>(st.midtick_safety_floor_allows),
        static_cast<unsigned long long>(st.mgr_frames),
        static_cast<unsigned long long>(st.dying_trails_scanned),
        static_cast<unsigned long long>(st.dying_trails_inline_timer),
        static_cast<unsigned long long>(st.dying_trails_expired),
        static_cast<unsigned long long>(st.dying_trails_copies_saved),
        static_cast<unsigned long long>(st.timestamps_compacted),
        static_cast<unsigned long long>(st.galaxy_ships_prefiltered),
        static_cast<unsigned long long>(st.active_ships_updated),
        static_cast<unsigned long long>(st.ship_gfx_updates),
        static_cast<unsigned long long>(st.shield_hits_scanned),
        static_cast<unsigned long long>(st.shield_hits_expired),
        static_cast<unsigned long long>(st.shield_hits_moves_saved),
        static_cast<unsigned long long>(st.sub_fx_noop_skips),
        static_cast<unsigned long long>(st.transform_fast_calls),
        static_cast<unsigned long long>(st.destroy_null_releases_elided),
        static_cast<unsigned long long>(st.verify_checks),
        static_cast<unsigned long long>(st.verify_mismatches));
}

} // namespace mts::s9
