#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Stage 9 Umbrella Module: Late-Game Fleet Combat & 3D System Battle Overhaul
// (MTS_OPT_S9_COMBAT)
// ============================================================================
// Audited against Stellaris Corona Borealis v4.6.2 (9281), ImageBase 0x140000000.
// Dispatches the 4 Stage 9 combat simulation and 3D battle rendering modules
// inside namespace mts::s9:
//
//   - S9A (opt_s9a_phase4_fleet, mts::s9):
//       Phase 4 Fleet Combat Target-Cache Construction (0x00bb60b0) &
//       Fleet-Level Target Scoring (0x00e95320 / 0x00e95c14 / 0x00bb7720 /
//       0x00bb7bd0 / 0x00bb9ab0 / 0x00e9ad60).
//   - S9B (opt_s9b_weapon_target, mts::s9):
//       L2-resident flat per-subtick ShipTargetHotEntry table & hoisted
//       weapon target-selection fast-path (0x00bb8dd0 / 0x00bb920a /
//       0x00bb95c0 / 0x00bb8900 / 0x00bba0c0 / 0x00bba7eb / 0x00bbeb50).
//   - S9C (opt_s9c_ship_dmgmath, mts::s9):
//       128-bit _mul128 fixed-point combat damage math & component hot paths
//       (0x00dc4f40 / 0x00bb4f97 / 0x00bb4ef0 / 0x0072aa90 / 0x0071e6a0 /
//        0x00730500 / 0x00dc46a0).
//   - S9D (opt_s9d_sys3d_render, mts::s9):
//       3D Solar-System foreground battle rendering: frozen-subtick duplicate
//       MidTickRender suppressor (s9d_should_allow_midtick_render),
//       CShieldHitEffect O(N) compaction (0x010b5e80), and CShipGraphics
//       acceleration (0x010afe00 / 0x010ae7f0).
//
// Env toggles:
//   MTS_OPT_S9_COMBAT=1          (master switch, default 0 -> 0 hooks when off)
//   MTS_OPT_S9A_PHASE4=1         (Stage 9A switch, default 1 when S9 enabled)
//   MTS_OPT_S9B_WEAPON_TARGET=1  (Stage 9B switch, default 1 when S9 enabled)
//   MTS_OPT_S9C_SHIP_DMGMATH=1   (Stage 9C switch, default 1 when S9 enabled)
//   MTS_OPT_S9D_SYS3D_RENDER=1   (Stage 9D switch, default 1 when S9 enabled)
//   MTS_OPT_S9D_SUBTICK_DEDUP=1  (Stage 9D MidTickRender subtick dedup)
//   MTS_S9_COMBAT_VERIFY=0|1|N   (live shadow-verifier against vanilla; default 0)
// ============================================================================

OptModuleResult init_opt_s9_combat(const MtContext& ctx);
void            shutdown_opt_s9_combat(bool process_terminating);
void            append_opt_s9_combat_json(char* buf, size_t buf_cap, size_t* pos);
bool            opt_s9_should_allow_midtick_render() noexcept;

} // namespace mts
