#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::s9 {

// ============================================================================
// Stage 9D 3D Solar-System Combat Render & Sub-Tick Deduplication Sub-Module
// (`opt_s9d_sys3d_render`, namespace `mts::s9`)
//
// Target binary: Stellaris Corona Borealis v4.6.2 (9281),
//   TimeDateStamp = 0x6b12a621, ImageBase = 0x140000000.
//
// Strictly visual / render-pacing optimizations — ZERO simulation state mutations,
// ZERO RNG perturbations, ZERO checksum impact, ZERO static `.tls` buffers,
// and ZERO off-Main-Thread D3D11 / CPdxEntity scene mutations:
//
//   [Part A] Sub-Tick Frozen-Coordinate Duplicate MidTickRender Suppressor
//     (`s9d_should_allow_midtick_render()`, MTS_OPT_S9D_SUBTICK_DEDUP=1):
//     - In a 6,302-ship + 6,398-missile 1920x1080 3D solar-system battle
//       (`viewed_sys >= 0`), rendering a single 3D frame takes ~110 ms (> 16.6 ms),
//       causing every `ShouldRenderMidTick` checkpoint inside the SAME `MicroUpdate`
//       sub-tick (`[CGameState + 0x08]`) to fire another 110 ms `MidTickRender`
//       (`30.71%` of total Main-Thread wall time!) even though ship/missile
//       coordinates only advance once per `MicroUpdate` sub-tick.
//     - Allows 100% unthrottled native FPS whenever paused, in Galaxy View
//       (`viewed_sys < 0`), exiting, or during any live user mouse/keyboard/scroll/
//       camera-VP/system-switch interaction (with a 250 ms grace window).
//     - Otherwise limits 3D Solar-System View to at most 1 actual `MidTickRender`
//       per unique simulation `subtick` (verified via `[gfx_master_ctx + 0xd8]`
//       frame-timestamp confirmation so early <16.6ms pre-render polls never
//       consume the sub-tick's frame allowance), backed by a 250 ms (`>= 4 Hz`)
//       QPC safety ceiling for long modded event scripts and a 0.5 ms `__rdtsc()`
//       negative-decision fast path.
//
//   [Part B] 3D Solar-System Ship & Effect Frame Assembly Accelerators
//     (4 exclusive .pdata detours, 0 RVA overlaps across all Stages 3A-9):
//     - S9D1 (`0x010b5e80`, `CShipGraphicsManager::Update`, 9.67%+ Main Incl):
//       1. Two-pointer O(N) dying-trail compaction on `0xe50`-byte (`3,664 B`)
//          `CTrailEffect` structs with inline 30 Hz fade-step timer check
//          (`0x027a316c` = 1/30s, touching 8B instead of 3.6 KB and eliminating
//          self-copies and dead-over-dead 3,664 B copies).
//       2. Single-pass O(N) `memmove` timestamp-window compaction (`[mgr+0x88]`,
//          replacing `O(K*N)` repeated `RemoveAt(0)` `0x010b7790` shifts).
//       3. Hoisted `viewed_sys` + devirtualized `CShip` coordinate pre-filter on
//          the galaxy-wide `CGameState::m_AllShips` (`35,000+` ships/frame) scan,
//          eliminating ~60,000 virtual calls and ~30,000 `g_GalObjPool` lookups/frame.
//       4. Prefetched active `CShipGraphics` (`0x2e0` B) & trail control-block loop.
//     - S9D2 (`0x010afe00`, `CShipGraphics::Update`, 13.91% Main Incl, XMM float ABI):
//       1. Single `CShip*` + `CFleet*` pool resolution & hoisted observer/system
//          visibility context across the entire per-ship update.
//       2. Two-pointer O(N) `CShieldHitEffect` (`0xa0 = 160 B`) compaction using
//          exact `0x010b8010` move-assignment (`[+0x08]` `unique_ptr` transfer)
//          and single-call batch `0x010baab0` tail destruction.
//       3. O(1) proven zero-visual-loss no-op fast-skips on inactive per-ship
//          effect updaters (`0x010b12d0`, `0x010b1eb0`, `0x010b44d0`,
//          `0x010b1f00`, `0x010b2130`).
//     - S9D3 (`0x010ae7f0`, `CShipGraphics::UpdateTransform`, XMM float ABI):
//       Eliminates duplicate `g_ShipPool` / `g_FleetPool` / `0x010b54c0` /
//       `0x010b31f0` lookups and shares pre-resolved ship/fleet state with S9D2.
//     - S9D4 (`0x010ae420`, `CShipGraphics::DestroyGraphics`):
//       Guards null effect handles (`+0x148, +0x128, +0x130, +0x138`) before
//       `0x011b2c90`, eliminating 25,200+ redundant `std::function` virtual
//       destructor calls when exiting a 6,302-ship solar system.
// ============================================================================

namespace s9d_rva {

// 4 Exclusive Hook Targets (all verified .pdata BeginAddress entries, 0 collisions)
inline constexpr uint32_t kShipGraphicsMgrUpdate      = 0x010b5e80u; // S9D1
inline constexpr uint32_t kShipGraphicsUpdate         = 0x010afe00u; // S9D2
inline constexpr uint32_t kShipGraphicsTransform      = 0x010ae7f0u; // S9D3
inline constexpr uint32_t kShipGraphicsDestroy        = 0x010ae420u; // S9D4

// Audited internal Stellaris v4.6.2 helpers (called/compared read-only, NEVER hooked)
inline constexpr uint32_t kShipGraphicsCtor           = 0x010adb90u;
inline constexpr uint32_t kShipGraphicsFieldDtor      = 0x010ae2d0u;
inline constexpr uint32_t kShipGraphicsGetEntity      = 0x010ae3e0u; // CShipGraphics::vt[2]
inline constexpr uint32_t kShipGraphicsIsEntityVis    = 0x010ae620u;
inline constexpr uint32_t kShipGraphicsIsDeathFading  = 0x010ae650u;
inline constexpr uint32_t kShipGraphicsUpdatePose     = 0x010aebc0u; // encloses 0x010aec1c
inline constexpr uint32_t kShipGraphicsApplyShader    = 0x010afb60u;
inline constexpr uint32_t kShipGraphicsEnsureEntities = 0x010b0af0u;
inline constexpr uint32_t kShipGraphicsUpdateJumpFx   = 0x010b12d0u;
inline constexpr uint32_t kShipGraphicsClearAuxFx     = 0x010b1eb0u;
inline constexpr uint32_t kShipGraphicsUpdateDmgFx    = 0x010b1f00u;
inline constexpr uint32_t kShipGraphicsUpdateAuraFx   = 0x010b2130u;
inline constexpr uint32_t kShipGraphicsGetActiveSlot  = 0x010b2c00u;
inline constexpr uint32_t kShipGraphicsDestroyMeshes  = 0x010b2c40u;
inline constexpr uint32_t kShipGraphicsSyncBuildState = 0x010b31f0u;
inline constexpr uint32_t kShipGraphicsOrderSpecial   = 0x010b3aa0u;
inline constexpr uint32_t kShipGraphicsSyncOverride   = 0x010b3f00u;
inline constexpr uint32_t kShipGraphicsUpdateMiaFx    = 0x010b44d0u;
inline constexpr uint32_t kShipGraphicsStartDeathFade = 0x010b4830u;
inline constexpr uint32_t kShipGraphicsDeathKinematic = 0x010b50b0u;
inline constexpr uint32_t kShipShouldRenderInSys      = 0x010b54c0u;
inline constexpr uint32_t kMgrRemoveShipGraphicsAt    = 0x010b5ad0u;
inline constexpr uint32_t kMgrShouldShowShipInSys     = 0x010b61c0u;
inline constexpr uint32_t kMgrUpdateFleetEffects      = 0x010b6f10u;
inline constexpr uint32_t kShieldHitMoveAssign        = 0x010b8010u;
inline constexpr uint32_t kMgrInsertTrailAt           = 0x010b93d0u;
inline constexpr uint32_t kMgrInsertShipGfxAt         = 0x010b9590u;
inline constexpr uint32_t kShieldHitRemoveRange       = 0x010baab0u;
inline constexpr uint32_t kGfxReleaseEffectHandle     = 0x011b2c90u;
inline constexpr uint32_t kGfxStopEffectHandle        = 0x011b2e40u;
inline constexpr uint32_t kTrailEffectCtor            = 0x0151b860u;
inline constexpr uint32_t kTrailEffectAssign          = 0x0151bd80u; // called by 0x010b7ee0
inline constexpr uint32_t kTrailEffectUpdate          = 0x0151bee0u;
inline constexpr uint32_t kShieldHitReleaseFx         = 0x0152a9d0u;
inline constexpr uint32_t kShieldHitUpdateFx          = 0x0152ac10u;
inline constexpr uint32_t kCArrayU32RemoveRange       = 0x002a07f0u;
inline constexpr uint32_t kGetObserverOrLocalCountry  = 0x00303740u;
inline constexpr uint32_t kCalcHullRatioFixed         = 0x00dd3500u;
inline constexpr uint32_t kCopyShipColorUniforms      = 0x00fcf520u;
inline constexpr uint32_t kGetShipColorSource         = 0x01037180u;

// Devirtualized known engine vtable targets
inline constexpr uint32_t kFnRetTrue                  = 0x001c9600u; // mov al, 1; ret
inline constexpr uint32_t kFnRetFalse                 = 0x0016e4b0u; // xor al, al; ret
inline constexpr uint32_t kFnShipGetCoordVt1          = 0x001cad60u; // lea rax, [rcx + 0xa88]; ret
inline constexpr uint32_t kFnShipIsInSystemVt70       = 0x00dc9b50u;
inline constexpr uint32_t kVtableShipGraphics         = 0x025e9528u;

// Audited Stellaris v4.6.2 globals & .rdata constants
inline constexpr uint32_t kTrailFadeStepFloat         = 0x027a316cu; // float 0.033333335f (1/30 s)
inline constexpr uint32_t kFixedDivisorFloat          = 0x027a34e8u; // float 100000.0f
inline constexpr uint32_t kInMidTickRenderFlag        = 0x02a35848u; // uint8_t
inline constexpr uint32_t kInMidTickRenderFlag2       = 0x02a359c0u; // uint8_t
inline constexpr uint32_t kSdlVideoDevicePtr          = 0x02b21568u; // SDL_VideoDevice*
inline constexpr uint32_t kFleetPoolPtr               = 0x03357ba0u; // CEntityPool<CFleet>*
inline constexpr uint32_t kNullCountryPtr             = 0x03358118u; // CCountry*
inline constexpr uint32_t kNullFleetPtr               = 0x03358130u; // CFleet*
inline constexpr uint32_t kNullShipPtr                = 0x033587a8u; // CShip*
inline constexpr uint32_t kNullGalObjPtr              = 0x03359b80u; // CGalacticObject*
inline constexpr uint32_t kGameStatePtr               = 0x03359b98u; // CGameState*
inline constexpr uint32_t kShipPoolPtr                = 0x0335a1c8u; // CEntityPool<CShip>*
inline constexpr uint32_t kGalObjPoolPtr              = 0x0335a398u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kMgrSpawnGuardByte          = 0x0335a3a0u; // uint8_t scoped flag
inline constexpr uint32_t kAppRootForDestroyPtr       = 0x0335a3d0u; // root for 0x010ae420 reg_id
inline constexpr uint32_t kInGameIdlerPtr             = 0x0335a3d8u; // CInGameIdler*
inline constexpr uint32_t kMgrTimestampWindowFloat    = 0x0335a6f0u; // float window sec
inline constexpr uint32_t kDebugSpawnDmgFxByte        = 0x0339a824u; // uint8_t debug flag
inline constexpr uint32_t kDebugRaycastDrawByte       = 0x0339a825u; // uint8_t debug flag
inline constexpr uint32_t kDebugDissolveOverrideByte  = 0x0339a826u; // uint8_t debug flag
inline constexpr uint32_t kGraphicsPtr                = 0x0339b050u; // CGraphics*

// Audited struct strides & field offsets
inline constexpr size_t   kShipGraphicsStride         = 0x2e0u;      // 736 bytes
inline constexpr size_t   kTrailEffectStride          = 0xe50u;      // 3,664 bytes
inline constexpr size_t   kShieldHitStride            = 0x0a0u;      // 160 bytes
inline constexpr size_t   kDamageFxStride             = 0x040u;      // 64 bytes
inline constexpr size_t   kShipEntitySlotStride       = 0x028u;      // 40 bytes

inline constexpr size_t   kPoolSlotsOff               = 0x018u;
inline constexpr size_t   kPoolCapOff                 = 0x020u;

inline constexpr size_t   kGameStateSubTickOff        = 0x008u;      // uint32_t subtick_counter
inline constexpr size_t   kGameStateAllShipsDataOff   = 0x338u;      // uint32_t*
inline constexpr size_t   kGameStateAllShipsSizeOff   = 0x344u;      // int32_t

inline constexpr size_t   kIdlerGfxMasterCtxOff       = 0x0e8u;      // uint8_t* (+0xd8 double last_render_sec)
inline constexpr size_t   kGfxMasterLastRenderSecOff  = 0x0d8u;      // uint64_t / double
inline constexpr size_t   kIdlerCamVpOff              = 0x298u;      // float[16]
inline constexpr size_t   kIdlerCamPosOff             = 0x398u;      // float[3]
inline constexpr size_t   kIdlerViewedSysOff          = 0x48cu;      // int32_t (-1 = Galaxy, >=0 = System)
inline constexpr size_t   kIdlerGameSpeedOff          = 0x590u;      // int32_t
inline constexpr size_t   kIdlerGamePausedOff         = 0x594u;      // uint8_t (0 = running, 1 = paused)
inline constexpr size_t   kIdlerInMidTickOff          = 0x5d0u;      // uint8_t
inline constexpr size_t   kIdlerExitingOff            = 0xaf0u;      // uint8_t

inline constexpr size_t   kGraphicsActiveOff          = 0x090u;      // uint8_t

} // namespace s9d_rva

// ============================================================================
// Static Signature Verification Table (auto-discovered by mt/verify_all.py)
// ============================================================================
struct S9DSys3dRenderVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_s9d_sys3d_render_verify_table(const S9DSys3dRenderVerifyEntry** out_entries) noexcept;

// ============================================================================
// Pure Testable Core Data Structures & Algorithms (shared with unit tests)
// ============================================================================

struct S9DSubtickDedupInput {
    int64_t  now_qpc           = 0;
    int64_t  grace_qpc         = 0;     // e.g. 250 ms in QPC ticks
    int64_t  max_dedup_qpc     = 0;     // e.g. 250 ms (4 Hz safety floor) in QPC ticks
    bool     enabled           = true;
    bool     window_active     = true;
    bool     has_game_state    = true;
    bool     has_idler         = true;
    bool     exiting           = false;
    bool     paused            = false;
    int32_t  viewed_sys        = -1;
    uint32_t subtick           = 0;
    bool     has_frame_stamp   = false;
    uint64_t frame_stamp_bits  = 0;     // bit pattern of [gfx_master_ctx + 0xd8]
    bool     user_input_active = false;
    float    cam_vp[16]        = {};
    float    cam_pos[3]        = {};
};

struct S9DSubtickDedupState {
    bool     initialized            = false;
    bool     was_minimized          = false;
    bool     cam_initialized        = false;
    int32_t  last_viewed_sys        = -2;
    float    last_vp[16]            = {};
    float    last_pos[3]            = {};
    int64_t  input_grace_until_qpc  = 0;

    bool     subtick_tracked        = false;
    uint32_t tracked_subtick        = 0;
    uint64_t entry_frame_stamp_bits = 0;
    bool     rendered_in_subtick    = false;
    int64_t  last_render_qpc        = 0;
};

enum class S9DDedupReason : uint8_t {
    AllowedDisabledOrMissing = 0,
    AllowedGalaxyView        = 1,
    AllowedPausedOrExiting   = 2,
    AllowedRestoreOrSysSwitch= 3,
    AllowedCameraMoved       = 4,
    AllowedUserInput         = 5,
    AllowedInputGraceWindow  = 6,
    AllowedFirstInSubtick    = 7,
    AllowedSafetyFloor250Ms  = 8,
    SuppressedDuplicateSubtick = 9,
};

// Pure state-machine evaluator for Part A `s9d_should_allow_midtick_render()`.
// Returns true iff `MidTickRender` is permitted to proceed.
bool s9d_eval_subtick_dedup_pure(
    const S9DSubtickDedupInput& in,
    S9DSubtickDedupState&       st,
    S9DDedupReason*             out_reason = nullptr) noexcept;

// Pure O(N) single-pass timestamp window compactor matching 0x010b5f1c..0x010b5f60
// (replaces repeated O(N) `RemoveAt(0)` `0x010b7790` calls with 1 `memmove`).
int32_t s9d_compact_timestamps_pure(
    float*  timestamps,
    int32_t count,
    float   cutoff) noexcept;

using S9DTrailUpdateFn = uint8_t (__fastcall*)(void* trail, void* ship_gfx, float dt_real);
using S9DTrailAssignFn = void*   (__fastcall*)(void* dst_trail, const void* src_trail);

struct S9DDyingTrailMetrics {
    uint64_t scanned          = 0;
    uint64_t inline_timer_hits= 0;
    uint64_t full_updates     = 0;
    uint64_t expired          = 0;
    uint64_t assign_copies    = 0;
    uint64_t copies_saved     = 0;
};

// Pure O(N) two-pointer dying-trail compactor matching 0x010b5ec8..0x010b5f04 + 0x010b7ee0
// with 100% bit-exact surviving element order and zero redundant 3,664-byte copies.
int32_t s9d_compact_dying_trails_pure(
    uint8_t*              dying_data,
    int32_t               count,
    float                 dt_real,
    float                 fade_step_thresh,
    S9DTrailUpdateFn      fn_update,
    S9DTrailAssignFn      fn_assign,
    S9DDyingTrailMetrics* out_metrics = nullptr);

using S9DShieldHitUpdateFn      = uint8_t (__fastcall*)(void* hit_fx, float dt_real, void* scene_gfx, void* ship_gfx);
using S9DShieldHitReleaseFn     = void    (__fastcall*)(void* hit_fx, void* scene_gfx);
using S9DShieldHitMoveAssignFn  = void*   (__fastcall*)(void* dst_hit, void* src_hit);
using S9DShieldHitRemoveRangeFn = int32_t (__fastcall*)(void* hit_array_hdr, int32_t begin_idx, int32_t end_idx);

struct S9DShieldHitMetrics {
    uint64_t scanned       = 0;
    uint64_t expired       = 0;
    uint64_t move_assigns  = 0;
    uint64_t moves_saved   = 0;
    uint64_t batch_shrinks = 0;
};

// Pure O(N) two-pointer CShieldHitEffect (`0xa0 = 160 B`) compactor matching
// 0x010aff12..0x010b0003 with exact `+0x08` unique_ptr move-assign semantics,
// exact `any_flag_60` (`r15b`) accumulation across all `[0..count)` elements,
// zero self-moves / dead-over-dead moves, and single-call batch tail destruction.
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
    S9DShieldHitMetrics*      out_metrics = nullptr);

// ============================================================================
// Telemetry Snapshot & Test Inspection Helpers
// ============================================================================
struct S9DSys3dRenderStats {
    bool     enabled                        = false;
    bool     installed                      = false;
    bool     subtick_dedup_enabled          = false;
    bool     mgr_update_enabled             = false;
    bool     ship_gfx_enabled               = false;
    uint32_t hooks_ok                       = 0;
    uint32_t hooks_failed                   = 0;

    // Part A: MidTickRender sub-tick deduplicator
    uint64_t midtick_polls                  = 0;
    uint64_t midtick_allowed                = 0;
    uint64_t midtick_suppressed_dup         = 0;
    uint64_t midtick_rdtsc_fast_skips       = 0;
    uint64_t midtick_input_wakes            = 0;
    uint64_t midtick_cam_wakes              = 0;
    uint64_t midtick_safety_floor_allows    = 0;

    // Part B1: CShipGraphicsManager::Update (0x010b5e80)
    uint64_t mgr_frames                     = 0;
    uint64_t dying_trails_scanned           = 0;
    uint64_t dying_trails_inline_timer      = 0;
    uint64_t dying_trails_expired           = 0;
    uint64_t dying_trails_copies_saved      = 0;
    uint64_t timestamps_compacted           = 0;
    uint64_t galaxy_ships_prefiltered       = 0;
    uint64_t active_ships_updated           = 0;

    // Part B2: CShipGraphics::Update / Transform / Destroy (0x010afe00 / 0x010ae7f0 / 0x010ae420)
    uint64_t ship_gfx_updates               = 0;
    uint64_t shield_hits_scanned            = 0;
    uint64_t shield_hits_expired            = 0;
    uint64_t shield_hits_moves_saved        = 0;
    uint64_t sub_fx_noop_skips              = 0;
    uint64_t transform_fast_calls           = 0;
    uint64_t destroy_null_releases_elided   = 0;

    // Shadow / self-verification counters
    uint64_t verify_checks                  = 0;
    uint64_t verify_mismatches              = 0;
};

S9DSys3dRenderStats get_s9d_sys3d_render_stats() noexcept;
void                reset_s9d_sys3d_render_stats_for_test() noexcept;

// ============================================================================
// Required Stage 9D Public Interface (`namespace mts::s9`)
// ============================================================================
OptModuleResult init_s9d_sys3d_render(const MtContext& ctx);
void            shutdown_s9d_sys3d_render(bool process_terminating);
void            append_s9d_sys3d_render_json(char* buf, size_t buf_cap, size_t* pos);

// Called from opt_scheduler's hk_ShouldRenderMidTick: returns false ONLY when a duplicate
// MidTickRender is requested within the SAME frozen-coordinate simulation sub-tick inside
// 3D Solar-System View while no live user camera/mouse/keyboard interaction is active.
bool            s9d_should_allow_midtick_render() noexcept;

} // namespace mts::s9
