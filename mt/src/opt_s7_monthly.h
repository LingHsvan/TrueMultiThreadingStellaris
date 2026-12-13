#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Stage 7A Module: MonthlyUpdate Overhaul (MTS_OPT_S7_MONTHLY)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.2 (9281), ImageBase 0x140000000.
// Targets the dominant bottlenecks inside MonthlyUpdate (0x002fe420) and its
// shared country/colony/border hot paths:
//
//   - S7M1 / S7M2 (opt_s7m_species_ethic):
//       CCountry::GetUniqueBaseSpecies (0x007cb990) O(1) gen-stamped dedup,
//       CColony::FindPopGroup (0x00ed7760) flat open-addressing side-index,
//       CEthic static modifier binding / 128-bit interned bitmask.
//   - S7M3 / S7M4 (opt_s7m_army):
//       Colony defense-army quota fast-match (0x00a55c10) and sequential
//       ordinal naming bitset + _tzcnt_u64 acceleration.
//   - S7M5 (opt_s7m_colony):
//       2-Stage deterministic inspector-commit parallel precomputation for
//       CColonyManager::MonthlyUpdate (0x00f6f850 / 0x00f70545 / 0x00eeb840)
//       + PopEthicWeights (0x007492a0) + zero-rate fast gates.
//   - S7M6 (opt_s7m_border):
//       Per-country Multi-Source CSR Dijkstra / BFS border distance collapse:
//         * 0x00bbb420 (CCountryBorders::GetBorderDistance, weighted + SharesBorder)
//         * 0x00bbbb30 (CCountryBorders::GetBorderDistanceToSystem, enclosing
//           prologue of .pdata chunk 0x00bbbb5a, always-bypass hops + static matrix)
//
// Env toggles:
//   MTS_OPT_S7_MONTHLY=1          (master switch, default 0 -> zero overhead when off)
//   MTS_OPT_S7_MONTHLY_SPECIES=1  (S7M1/S7M2, default 1 when master on)
//   MTS_OPT_S7_MONTHLY_ARMY=1     (S7M3/S7M4, default 1 when master on)
//   MTS_OPT_S7_MONTHLY_COLONY=1   (S7M5,      default 1 when master on)
//   MTS_OPT_S7_MONTHLY_BORDER=1   (S7M6,      default 1 when master on)
//   MTS_S7_MONTHLY_VERIFY=0|1|N   (live shadow-verify against vanilla; default 0)
// ============================================================================

OptModuleResult init_opt_s7_monthly(const MtContext& ctx);
void            shutdown_opt_s7_monthly(bool process_terminating);
void            append_opt_s7_monthly_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
