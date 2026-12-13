#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mts {

// ============================================================================
// Stage 7B Module: CAIInteriorMinister Reachable-Systems BFS & AI Building
//                  Evaluation Fast-Path (MTS_OPT_S7_INTERIOR)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.2 (9281), ImageBase 0x140000000,
// TimeDateStamp 0x6b12a621.
//
// Targets the UpdateAI giant-empire single-core CAICountry worker straggler tail
// (80.8% of worker CPU on 569-colony / 109-gateway saves):
//
//   1. S7I1 (0x0060e050, scripted_action.cpp GetReachableSystemsForCivilianFleet):
//      - Vanilla maintains `open_vec` and `visited_vec` as unsorted/linear-scanned
//        `CPdxArray<16B>` vectors, pops `open_vec[0]` via O(Q) `erase(begin())` shifts,
//        calls `0x00da4650(fleet)` on every edge (~15,000x/ship), and unconditionally
//        invokes `std::stable_sort` (`0x006103b0`) on `open_vec` at `0x0060e62c` and
//        `0x0060ea9c` on every duplicate hyperlane/bypass clique edge even when
//        `new_hops >= old_hops` (~6,000 merge sorts per civilian ship on 109 gateways!).
//      - Machine-code proof: BOTH hyperlane edges (`0x0060e4a3..0x0060e4a7`) and bypass
//        edges (`0x0060e918..0x0060e91c`) add strictly `+1` hop (`cur_hops + 1`),
//        inserting new items at `std::upper_bound` (`open_vec.end()`) and breaking out
//        of the outer loop at `0x0060e3d5..0x0060e3d9` when `cur_hops >= max_hops`
//        (`[0x0335a884]`, `NGameplay::STATION_BUILD_DISTANCE_MAX`).
//      - Replaced with a true O(N + E_unique) per-thread generation-stamped FIFO BFS
//        with destination-bypass clique deduplication (`bp_seen_gen`) and single
//        `fn_pdx_malloc` (`0x021ecde4`) output buffer allocation using the exact
//        `CPdxArray` vtable (`0x024e8198`), matching `orig_0x0060e050` 100%
//        element-for-element `(sys_ptr, hops)`.
//
//   2. S7I2a (0x004a83b0, CBuildingType::CanBuildOnPlanet) &
//      S7I2b (0x00c68500, CAIColonyBuildingEvalLambda):
//      - On 569-colony late-game saves, ~93-95% of colonies already have zero free
//        regular zone building slots, yet `0x00c68500` runs ~200 `HasTechnology` vcalls
//        and calls `0x004a83b0` (`out_tooltip == nullptr`), which constructs two 512-656B
//        `CScopeObject`s, evaluates `potential` CTriggers (`0x004a7820`), and scans all
//        569 empire colonies (`0x004aed10`) before checking `IsUnderColonization`
//        (`0x00ee4160`) or zone building-slot capacity (`0x00f80700` -> `0x00eec4a0`).
//      - S7I2b skips `0x00c68500` in ~40 ns on colonies under colonization or own
//        colonies with zero free regular zone slots (and no branch-office/holding match),
//        while S7I2a applies stateless O(1) structural pre-checks (`can_build` flag,
//        owner/branch-office/overlord category, colonization, zone free-slot capacity,
//        capital presence, and planet cap) whenever `out_tooltip == nullptr`.
//
// Env toggles:
//   MTS_OPT_S7_INTERIOR=1           (master switch, default 1 / true)
//   MTS_OPT_S7_INTERIOR_BFS=1       (S7I1 0x0060e050, default 1 when master on)
//   MTS_OPT_S7_INTERIOR_BUILDING=1  (S7I2 0x004a83b0 + 0x00c68500, default 1 when master on)
//   MTS_S7_INTERIOR_VERIFY=1        (live shadow verifier against vanilla; default 0)
// ============================================================================

namespace s7_interior_rva {

// Exclusive Stage 7B detour targets (3 sites, 0 overlap across all v4.6.2 modules)
inline constexpr uint32_t kGetReachableSystems       = 0x0060e050u; // S7I1 detour (.pdata ENTRY, size=0xb2a)
inline constexpr uint32_t kCanBuildOnPlanet          = 0x004a83b0u; // S7I2a detour (.pdata ENTRY, size=0xa3f)
inline constexpr uint32_t kAiEvalPlanetBuildings     = 0x00c68500u; // S7I2b detour (.pdata ENTRY, size=0x11c1)

// Audited internal Stellaris helpers (called directly, NEVER hooked by S7B)
inline constexpr uint32_t kCanFleetEnterSystem       = 0x0060cfc0u; // bool(CFleet*, CGalacticObject*)
inline constexpr uint32_t kCanFleetEnterUnexplored   = 0x00da4650u; // bool(CFleet*)
inline constexpr uint32_t kIsSystemUnexplored        = 0x00824300u; // bool(CCountry*, CGalacticObject*)
inline constexpr uint32_t kBypassCanBeUsedBy         = 0x006f11c0u; // bool(CBypass*, CCountry*)
inline constexpr uint32_t kPdxMalloc                 = 0x021ecde4u; // void*(size_t)
inline constexpr uint32_t kPdxFree                   = 0x021ecddcu; // void(void*)

inline constexpr uint32_t kGetBranchOfficeOwner      = 0x00ef7190u; // CCountry*(CPlanet*)
inline constexpr uint32_t kResolveOwnerIface         = 0x00deb860u; // void*(uint64_t encoded_handle)
inline constexpr uint32_t kIsPlanetUnderColonization = 0x00ee4160u; // bool(CPlanet*)
inline constexpr uint32_t kPlanetHasCapitalBuilding  = 0x00ef12e0u; // bool(CPlanet*, bool include_queue)
inline constexpr uint32_t kBuildingHasPlanetCap      = 0x004ae4a0u; // bool(CBuildingType*, CPlanet*)
inline constexpr uint32_t kBuildingGetPlanetCap      = 0x00ef0610u; // int32_t(CPlanet*, CBuildingType*)
inline constexpr uint32_t kPlanetCountBuilding       = 0x00ef0440u; // int32_t(CPlanet*, CBuildingType*, bool, uint32_t, bool)
inline constexpr uint32_t kPlanetCountQueuedInZone   = 0x00f80010u; // int32_t(CPlanet*, CZoneSlot*, int32_t, int32_t, uint32_t)
inline constexpr uint32_t kPlanetGetMaxZoneSlots     = 0x00ed1cd0u; // int32_t(CPlanet*, CZoneSlot*, int32_t, CCountry*)

// Audited vtables & globals
inline constexpr uint32_t kPdxSystemHopArrVtable     = 0x024e8198u; // CPdxArray<S7SystemHopEntry> vtable
inline constexpr uint32_t kStationBuildDistMaxGlobal = 0x0335a884u; // int32_t NGameplay::STATION_BUILD_DISTANCE_MAX
inline constexpr uint32_t kGalObjPoolPtr             = 0x0335a398u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kNullGalObjPtr             = 0x03359b80u; // CGalacticObject*
inline constexpr uint32_t kCountryPoolPtr            = 0x0335a1e8u; // CEntityPool<CCountry>*
inline constexpr uint32_t kNullCountryPtr            = 0x03358118u; // CCountry*
inline constexpr uint32_t kBypassPoolPtr             = 0x0335a228u; // CEntityPool<CBypass>*
inline constexpr uint32_t kNullBypassPtr             = 0x03359050u; // CBypass*
inline constexpr uint32_t kDistrictPoolPtr           = 0x0335a278u; // CEntityPool<CDistrict>* (handle @ +0x08)
inline constexpr uint32_t kNullDistrictPtr           = 0x03359898u; // CDistrict*
inline constexpr uint32_t kZoneLinkPoolPtr           = 0x0335a128u; // CEntityPool<CZoneLink>* (handle @ +0x10)
inline constexpr uint32_t kNullZoneLinkPtr           = 0x033598a8u; // CZoneLink*
inline constexpr uint32_t kZoneSlotPoolPtr           = 0x0335a350u; // CEntityPool<CZoneSlot>* (handle @ +0x08)
inline constexpr uint32_t kNullZoneSlotPtr           = 0x03357ee8u; // CZoneSlot* (g_NullZone)
inline constexpr uint32_t kNullBuildingPtr           = 0x033592d0u; // CBuilding* (g_NullBuilding)

// Audited struct offsets
inline constexpr size_t   kPoolSlotsOff              = 0x18u;
inline constexpr size_t   kPoolCapOff                = 0x20u;
inline constexpr size_t   kHandleIndexMask           = 0x00FFFFFFu;

// CFleet offsets (verified @ 0x0060e0b0..0x0060e163)
inline constexpr size_t   kFleetOwnerHandleOff       = 0x448u;      // uint32_t
inline constexpr size_t   kFleetCurSysHandleOff      = 0x5a8u;      // uint32_t (when state != 4)
inline constexpr size_t   kFleetAltSysHandleOff      = 0x5e0u;      // uint32_t (when state == 4)
inline constexpr size_t   kFleetMoveStateOff         = 0x690u;      // int32_t  (== 4 uses +0x5e0)

// CGalacticObject offsets (verified @ 0x0060e0fa, 0x0060e3df, 0x0060e688)
inline constexpr size_t   kGalObjHandleOff           = 0x08u;       // uint32_t
inline constexpr size_t   kGalObjBpDataOff           = 0x670u;      // const uint32_t*
inline constexpr size_t   kGalObjBpCntOff            = 0x67cu;      // int32_t
inline constexpr size_t   kGalObjAdjSysDataOff       = 0x1320u;     // const uint32_t*
inline constexpr size_t   kGalObjAdjSysCntOff        = 0x132cu;     // int32_t

// CBypass offsets (verified @ 0x0060e6fc, 0x0060e72f, 0x0060e7da)
inline constexpr size_t   kBypassHandleOff           = 0x08u;       // uint32_t
inline constexpr size_t   kBypassConnDataOff         = 0x40u;       // const uint32_t*
inline constexpr size_t   kBypassConnCntOff          = 0x4cu;       // int32_t
inline constexpr size_t   kBypassSysHandleOff        = 0x78u;       // uint32_t

// CCountry offsets (verified @ 0x0060e190, 0x0060e704, 0x004a870b, 0x004a880a)
inline constexpr size_t   kCountryHandleOff          = 0x20u;       // uint32_t
inline constexpr size_t   kCountryBpCacheDataOff     = 0x1d0u;      // const uint8_t*
inline constexpr size_t   kCountryBpCacheCntOff      = 0x1dcu;      // uint32_t
inline constexpr size_t   kCountryOverlordHandleOff  = 0x2af0u;     // uint32_t

// CBuildingType, CBuilding, CPlanet, CDistrict, CZoneLink, CZoneSlot & AI ctx offsets
// (verified @ 0x004a8620..0x004a8da7, 0x00f8071e..0x00f8082a, 0x00eec68b..0x00eec726, 0x00c68557..0x00c685eb)
inline constexpr size_t   kBldgTypeOwnerCatOff       = 0x1a68u;     // int32_t (0=owner, 1=branch_office, 2=overlord)
inline constexpr size_t   kBldgTypeFlagsOff          = 0x1a78u;     // uint8_t (bit 0 = capital, bit 6 = can_build)
inline constexpr uint8_t  kBldgFlagIsCapital         = 0x01u;
inline constexpr uint8_t  kBldgFlagCanDirectBuild    = 0x40u;
inline constexpr size_t   kBuildingTypePtrOff        = 0x20u;       // const CBuildingType* inside CBuilding

inline constexpr size_t   kPlanetBranchHoldingsCntOff = 0x7cu;      // int32_t ([planet+0x70..0x7c] stride 0x28)
inline constexpr size_t   kPlanetDistrictsDataOff    = 0x88u;       // const uint32_t*
inline constexpr size_t   kPlanetDistrictsCntOff     = 0x94u;       // int32_t
inline constexpr size_t   kPlanetOwnerRefOff         = 0x10f8u;     // uint64_t encoded owner ref for 0x00deb860

inline constexpr size_t   kDistrictHandleOff         = 0x08u;       // uint32_t
inline constexpr size_t   kDistrictZonesDataOff      = 0x30u;       // const uint32_t*
inline constexpr size_t   kDistrictZonesCntOff       = 0x3cu;       // int32_t

inline constexpr size_t   kZoneLinkHandleOff         = 0x10u;       // uint32_t (verified @ 0x00f807df)
inline constexpr size_t   kZoneLinkSlotHandleOff     = 0x20u;       // uint32_t (verified @ 0x00f807f8)

inline constexpr size_t   kZoneSlotHandleOff         = 0x08u;       // uint32_t (verified @ 0x00f80818)
inline constexpr size_t   kZoneSlotBldgsCntOff       = 0x1b4u;      // int32_t ([zone_slot+0x1a0+0x14], verified @ 0x00eec6be..0x00eec6e7)

inline constexpr size_t   kAiBuildCtxTypesArrPtrOff  = 0x10u;       // const CPdxArray<CBuildingType*>*
inline constexpr size_t   kAiBuildCtxCountryPtrOff   = 0x18u;       // const CCountry*

// Safety cap on pool slot array sizing before clean fallback to orig_0x0060e050
inline constexpr uint32_t kMaxBfsPoolSlots           = 262144u;

} // namespace s7_interior_rva

// Exact 16-byte Stellaris reachable-system entry layout returned in CPdxArray by 0x0060e050
struct S7SystemHopEntry {
    void*   sys  = nullptr;
    int32_t hops = 0;
    int32_t pad  = 0;
};
static_assert(sizeof(S7SystemHopEntry) == 16, "S7SystemHopEntry must be 16 bytes");

// Exact 24-byte Clausewitz CPdxArray<S7SystemHopEntry> layout
struct S7PdxSystemHopArray {
    void*             vtable   = nullptr;
    S7SystemHopEntry* data     = nullptr;
    int32_t           capacity = 0;
    int32_t           size     = 0;
};
static_assert(sizeof(S7PdxSystemHopArray) == 24, "S7PdxSystemHopArray must be 24 bytes");

struct S7InteriorVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S7InteriorStatsSnapshot {
    bool     enabled                        = false;
    bool     installed                      = false;
    bool     bfs_on                         = false;
    bool     building_on                    = false;
    uint32_t hooks_ok                       = 0;
    uint32_t hooks_failed                   = 0;

    // S7I1: Civilian Reachable-Systems BFS (0x0060e050)
    uint64_t bfs_fast_calls                 = 0;
    uint64_t bfs_fallback_calls             = 0;
    uint64_t bfs_systems_emitted            = 0;
    uint64_t bfs_clique_bp_skips            = 0;
    uint64_t bfs_max_hops_early_breaks      = 0;

    // S7I2a: CanBuildOnPlanet Tooltip-Free Fast-Reject (0x004a83b0)
    uint64_t can_build_tooltip_passthrough  = 0;
    uint64_t can_build_fast_reject_flags    = 0;
    uint64_t can_build_fast_reject_owner    = 0;
    uint64_t can_build_fast_reject_colonize = 0;
    uint64_t can_build_fast_reject_no_slots = 0;
    uint64_t can_build_fast_reject_cap      = 0;
    uint64_t can_build_forward_orig         = 0;

    // S7I2b: Colony-Level AI Building Eval Fast-Skip (0x00c68500)
    uint64_t colony_eval_calls              = 0;
    uint64_t colony_eval_empty_skips        = 0;
    uint64_t colony_eval_colonizing_skips   = 0;
    uint64_t colony_eval_full_slots_skips   = 0;
    uint64_t colony_eval_active_runs        = 0;

    // Shadow verification (MTS_S7_INTERIOR_VERIFY)
    uint64_t verify_limit                   = 0;
    uint64_t verify_checks                  = 0;
    uint64_t verify_mismatches              = 0;
};

// ============================================================================
// Pure, Hermetically Unit-Testable Core Components (Shared by Production & Tests)
// ============================================================================

struct S7BfsScratch {
    std::vector<uint32_t>         sys_seen_gen;
    std::vector<uint32_t>         bp_seen_gen;
    std::vector<uint32_t>         bp_seen_handle;
    std::vector<S7SystemHopEntry> queue;
    std::vector<S7SystemHopEntry> result;
    uint32_t                      cur_gen                = 0u;
    uint64_t                      last_clique_skips      = 0u;
    bool                          last_hit_max_hops_stop = false;

    void ensure_capacity(uint32_t sys_slots, uint32_t bp_slots) {
        if (sys_seen_gen.size() < sys_slots) {
            sys_seen_gen.resize(sys_slots, 0u);
        }
        if (bp_seen_gen.size() < bp_slots) {
            bp_seen_gen.resize(bp_slots, 0u);
            bp_seen_handle.resize(bp_slots, 0u);
        }
    }

    uint32_t next_generation() {
        uint32_t g = ++cur_gen;
        if (g == 0u) {
            std::fill(sys_seen_gen.begin(), sys_seen_gen.end(), 0u);
            std::fill(bp_seen_gen.begin(), bp_seen_gen.end(), 0u);
            std::fill(bp_seen_handle.begin(), bp_seen_handle.end(), 0u);
            cur_gen = 1u;
            g = 1u;
        }
        return g;
    }
};

// Exact O(N + E_unique) generation-stamped BFS matching 0x0060e050 element-for-element:
//   - Pushes `(start_sys, 0)` unconditionally (no entry filter on `start_sys`).
//   - Pops FIFO; appends popped `(u, cur_hops)` to `scratch.result`.
//   - Breaks out of the entire BFS immediately when `cur_hops >= max_hops`
//     (exact match to `0x0060e3d5: cmp r12d, [rbp+0x6f]; jge 0x14060eb21`).
//   - Expands hyperlanes `[u+0x1320..0x132c]` (+1 hop) then bypasses `[u+0x670..0x67c]`
//     -> `[bp_src+0x40..0x4c]` (+1 hop), evaluating `can_fleet_enter_unexplored()` at most
//     once lazily and deduplicating destination bypasses across K-gateway cliques in O(1).
template <typename Adapter>
void s7_run_reachable_systems_bfs(
    S7BfsScratch& scratch,
    uint32_t      sys_pool_cap,
    uint32_t      bp_pool_cap,
    int32_t       max_hops,
    void*         start_sys,
    uint32_t      start_sys_slot,
    Adapter&      adapter)
{
    const uint32_t sys_slots = sys_pool_cap + 1u; // slot `sys_pool_cap` reserved for g_NullGalacticObject
    const uint32_t bp_slots  = bp_pool_cap + 1u;
    scratch.ensure_capacity(sys_slots, bp_slots);

    const uint32_t gen = scratch.next_generation();
    scratch.queue.clear();
    scratch.result.clear();
    scratch.last_clique_skips      = 0u;
    scratch.last_hit_max_hops_stop = false;

    const uint32_t safe_start_slot = (start_sys_slot < sys_slots) ? start_sys_slot : sys_pool_cap;
    scratch.sys_seen_gen[safe_start_slot] = gen;
    scratch.queue.push_back({ start_sys, 0, 0 });

    size_t q_head = 0u;
    int8_t can_enter_unexplored = -1; // -1 = unevaluated, 0 = false, 1 = true

    while (q_head < scratch.queue.size()) {
        const S7SystemHopEntry cur = scratch.queue[q_head++];
        scratch.result.push_back(cur);

        if (cur.hops >= max_hops) {
            scratch.last_hit_max_hops_stop = true;
            break;
        }

        const int32_t next_hops = cur.hops + 1;

        // 1. Hyperlane neighbor handles ([sys + 0x1320 .. +0x132c])
        const uint32_t* hl_ptr = nullptr;
        int32_t         hl_cnt = 0;
        adapter.get_hyperlane_handles(cur.sys, &hl_ptr, &hl_cnt);
        if (hl_ptr != nullptr && hl_cnt > 0) {
            for (int32_t i = 0; i < hl_cnt; ++i) {
                uint32_t dst_slot = sys_pool_cap;
                void*    dst_sys  = adapter.resolve_system(hl_ptr[i], &dst_slot);
                if (dst_slot >= sys_slots) {
                    dst_slot = sys_pool_cap;
                }
                if (scratch.sys_seen_gen[dst_slot] == gen) {
                    continue;
                }
                scratch.sys_seen_gen[dst_slot] = gen;

                if (!adapter.can_fleet_enter_system(dst_sys)) {
                    continue;
                }
                if (can_enter_unexplored < 0) {
                    can_enter_unexplored = adapter.can_fleet_enter_unexplored() ? 1 : 0;
                }
                if (can_enter_unexplored == 0 && adapter.is_system_unexplored(dst_sys)) {
                    continue;
                }
                scratch.queue.push_back({ dst_sys, next_hops, 0 });
            }
        }

        // 2. Bypass neighbor handles ([sys + 0x670 .. +0x67c] -> [bp_src + 0x40 .. +0x4c])
        const uint32_t* bp_ptr = nullptr;
        int32_t         bp_cnt = 0;
        adapter.get_system_bypass_handles(cur.sys, &bp_ptr, &bp_cnt);
        if (bp_ptr != nullptr && bp_cnt > 0) {
            for (int32_t i = 0; i < bp_cnt; ++i) {
                const void* bp_src = adapter.resolve_valid_usable_bypass(bp_ptr[i]);
                if (bp_src == nullptr) {
                    continue;
                }
                const uint32_t* conn_ptr = nullptr;
                int32_t         conn_cnt = 0;
                adapter.get_bypass_conn_handles(bp_src, &conn_ptr, &conn_cnt);
                if (conn_ptr == nullptr || conn_cnt <= 0) {
                    continue;
                }
                for (int32_t j = 0; j < conn_cnt; ++j) {
                    const uint32_t bp_dst_h   = conn_ptr[j];
                    const uint32_t bp_dst_idx = static_cast<uint32_t>(bp_dst_h & s7_interior_rva::kHandleIndexMask);
                    if (bp_dst_idx < bp_pool_cap &&
                        scratch.bp_seen_gen[bp_dst_idx] == gen &&
                        scratch.bp_seen_handle[bp_dst_idx] == bp_dst_h)
                    {
                        ++scratch.last_clique_skips;
                        continue;
                    }

                    const void* bp_dst = adapter.resolve_valid_usable_bypass(bp_dst_h);
                    if (bp_dst_idx < bp_pool_cap) {
                        scratch.bp_seen_gen[bp_dst_idx]    = gen;
                        scratch.bp_seen_handle[bp_dst_idx] = bp_dst_h;
                    }
                    if (bp_dst == nullptr) {
                        continue;
                    }

                    const uint32_t dst_sys_h = adapter.get_bypass_system_handle(bp_dst);
                    uint32_t       dst_slot  = sys_pool_cap;
                    void*          dst_sys   = adapter.resolve_system(dst_sys_h, &dst_slot);
                    if (dst_slot >= sys_slots) {
                        dst_slot = sys_pool_cap;
                    }
                    if (scratch.sys_seen_gen[dst_slot] == gen) {
                        continue;
                    }
                    scratch.sys_seen_gen[dst_slot] = gen;

                    if (!adapter.can_fleet_enter_system(dst_sys)) {
                        continue;
                    }
                    if (can_enter_unexplored < 0) {
                        can_enter_unexplored = adapter.can_fleet_enter_unexplored() ? 1 : 0;
                    }
                    if (can_enter_unexplored == 0 && adapter.is_system_unexplored(dst_sys)) {
                        continue;
                    }
                    scratch.queue.push_back({ dst_sys, next_hops, 0 });
                }
            }
        }
    }
}

// Classification reason for S7I2a fast-reject pre-checks (when out_tooltip == nullptr)
enum class S7CanBuildPrecheckVerdict : uint8_t {
    PassToOriginal = 0,
    RejectInvalidOrFlags,
    RejectOwnerCategory,
    RejectUnderColonization,
    RejectNoFreeZoneSlots,
    RejectCapitalOrPlanetCap,
};

// Pure stateless S7I2a fast-reject evaluator (100% sound: returns Reject* ONLY when
// `orig_0x004a83b0` with `out_tooltip == nullptr` is mathematically guaranteed to return `false`).
template <typename BldgAdapter>
S7CanBuildPrecheckVerdict s7_eval_can_build_precheck(
    const void*  btype,
    const void*  country,
    const void*  planet,
    const void*  zone,
    const void*  existing_bldg,
    bool         is_upgrade,
    BldgAdapter& adapter)
{
    // 1. btype->IsValid() (0x004a83ed..0x004a8405)
    if (!adapter.is_btype_valid(btype)) {
        return S7CanBuildPrecheckVerdict::RejectInvalidOrFlags;
    }

    // 2. Direct-buildable bit (bit 6 of +0x1a78) or self-type upgrade check
    //    (0x004a88c0..0x004a88e6 & 0x004a8a13..0x004a8a17)
    const uint8_t flags_1a78 = adapter.get_btype_flags(btype);
    if (!is_upgrade) {
        if ((flags_1a78 & s7_interior_rva::kBldgFlagCanDirectBuild) == 0u) {
            return S7CanBuildPrecheckVerdict::RejectInvalidOrFlags;
        }
    } else {
        if (existing_bldg != nullptr && adapter.get_existing_bldg_type(existing_bldg) == btype) {
            return S7CanBuildPrecheckVerdict::RejectInvalidOrFlags;
        }
    }

    // 3. Building owner category (+0x1a68) vs planet owner / branch office / overlord
    //    (0x004a8620..0x004a8819)
    const int32_t  build_cat = adapter.get_btype_owner_cat(btype);
    const uint32_t country_h = adapter.get_country_handle(country);
    if (build_cat == 1) {
        if (adapter.get_branch_office_owner(planet) != country) {
            return S7CanBuildPrecheckVerdict::RejectOwnerCategory;
        }
    }
    if (build_cat == 0 || build_cat == 2) {
        const uint32_t planet_owner_h = adapter.get_planet_owner_handle(planet);
        if (build_cat == 0) {
            if (planet_owner_h != country_h) {
                return S7CanBuildPrecheckVerdict::RejectOwnerCategory;
            }
        } else {
            if (adapter.get_country_overlord_handle_by_id(planet_owner_h) != country_h) {
                return S7CanBuildPrecheckVerdict::RejectOwnerCategory;
            }
        }
    }

    // 4. Planet under colonization (0x004a8a37..0x004a8a46)
    if (adapter.is_planet_under_colonization(planet)) {
        return S7CanBuildPrecheckVerdict::RejectUnderColonization;
    }

    // 5. Regular zone free-slot capacity gate (0x004a8d3d..0x004a8db6 -> 0x00f80700 / 0x00eec4a0)
    //    Applies when building a new regular building (`!is_upgrade && build_cat == 0 && !has_existing`).
    if (!is_upgrade && build_cat == 0) {
        const bool has_existing = (existing_bldg != nullptr) && adapter.is_existing_bldg_valid(existing_bldg);
        if (!has_existing) {
            const bool zone_valid = (zone != nullptr) && adapter.is_zone_slot_valid(zone);
            if (zone_valid) {
                if (!adapter.zone_slot_has_free_regular_capacity(planet, zone, country, country_h)) {
                    return S7CanBuildPrecheckVerdict::RejectNoFreeZoneSlots;
                }
            } else {
                if (!adapter.planet_has_any_free_regular_zone_slot(planet, country, country_h)) {
                    return S7CanBuildPrecheckVerdict::RejectNoFreeZoneSlots;
                }
            }
        }
    }

    // 6. Capital building already present on planet (0x004a8b76..0x004a8b9d)
    if (!is_upgrade && ((flags_1a78 & s7_interior_rva::kBldgFlagIsCapital) != 0u)) {
        if (adapter.planet_has_capital_building(planet)) {
            return S7CanBuildPrecheckVerdict::RejectCapitalOrPlanetCap;
        }
    }

    // 7. Per-planet building limit `planet_limit` (0x004a8bf5..0x004a8c39)
    if (adapter.btype_has_planet_cap(btype, planet)) {
        const int32_t max_on_planet = adapter.btype_get_planet_cap(planet, btype);
        const int32_t cur_on_planet = adapter.planet_count_building(planet, btype, country_h);
        if (cur_on_planet >= max_on_planet) {
            return S7CanBuildPrecheckVerdict::RejectCapitalOrPlanetCap;
        }
    }

    return S7CanBuildPrecheckVerdict::PassToOriginal;
}

// Parse MTS_S7_INTERIOR_VERIFY environment value:
//   unset / "" / "0" / "false" / "off" -> 0
//   "1" / "true" / "on"                -> 512
//   "all"                              -> UINT64_MAX
//   positive integer N                 -> N
uint64_t parse_s7_interior_verify_limit(const wchar_t* value);

// Expose verified hook table for verify_all.py and test_s7_interior.cpp
size_t get_s7_interior_verify_table(const S7InteriorVerifyEntry** out_entries);

// Thread-safe telemetry snapshot
S7InteriorStatsSnapshot get_opt_s7_interior_stats();

// Standard Stage 7B MtModule Entry Points
OptModuleResult init_opt_s7_interior(const MtContext& ctx);
void            shutdown_opt_s7_interior(bool process_terminating);
void            append_opt_s7_interior_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
