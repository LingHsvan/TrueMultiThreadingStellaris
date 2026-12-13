#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Stage 8 Umbrella Module: DailyUpdate Main-Thread & Pop/Fleet/Storm Overhaul
// (MTS_OPT_S8_DAILY)
// ============================================================================
// Audited against Stellaris Corona Borealis v4.6.2 (9281), ImageBase 0x140000000.
// Targets the remaining dominant main-thread & worker bottlenecks inside
// DailyUpdate (0x002f9ac0) and CPopGroup/CFleet/CCosmicStormManager hot paths:
//
//   - S8A (opt_s8a_popmod_lazy, mts::s8):
//       Demand-driven lazy UI tooltip provenance (m_Children) for
//       CPopGroup::RebuildModifierNode (0x00740700) with on-demand
//       materialization on CModifier tooltip readers (0x002d6940 et al.), plus
//       leaf-destination fast-skips on CModifierNode::AddChildNode overloads
//       (0x0074de30, 0x006ee240).
//   - S8B (opt_s8b_fleet_serial, mts::s8):
//       CFleet::DailyUpdateSerial (0x00d7f150) sub-pass short-circuits:
//       UpdateLeaderMonthlyExp (0x00d82a30), UpdateBombardmentSerial (0x00d80ba0),
//       UpdateFollowFleetSerial (0x00d813e0), UpdateOrdersSerial (0x00d81680) /
//       CFleetOrderMgr::DailyUpdate (0x00e10e30), and UpdateHullBalanceSerial
//       (0x00da6560).
//   - S8C (opt_s8c_pop_daily, mts::s8):
//       CPopGroup::DailyUpdateSerial (0x0073cb50) & steady-state PopGroup
//       daily fast-paths (plus pre-passes 0x0073c140 / 0x0073c720 if active).
//   - S8D (opt_s8d_storm_vis, mts::s8):
//       CCosmicStormManager daily update (0x00f42cb0 / 0x00ec8790) &
//       DailyUpdate Country/Visibility Pass 6 (0x0034a230 / 0x00363190 /
//       0x007c1910).
//
// Env toggles:
//   MTS_OPT_S8_DAILY=1          (master switch, default 0 -> 0 hooks when off)
//   MTS_S8_DAILY_VERIFY=0|1|N   (live shadow-verify against vanilla; default 0)
// ============================================================================

OptModuleResult init_opt_s8_daily(const MtContext& ctx);
void            shutdown_opt_s8_daily(bool process_terminating);
void            append_opt_s8_daily_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
