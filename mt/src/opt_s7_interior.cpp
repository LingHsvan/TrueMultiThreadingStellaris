#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s7_interior.h"

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <new>
#include <windows.h>

namespace mts {

namespace {

// ============================================================================
// Verified 12-Byte Function Prologues (Stellaris Corona Borealis v4.6.2 / 9281)
// ============================================================================

constexpr uint8_t kSigGetReachableSystems[12] = {
    0x44, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53
};
constexpr uint8_t kSigCanBuildOnPlanet[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x4c, 0x89, 0x4c, 0x24, 0x20, 0x55, 0x56
};
constexpr uint8_t kSigAiEvalPlanetBuildings[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53
};

constexpr S7InteriorVerifyEntry kS7InteriorVerifyTable[] = {
    { "S7I1_GetReachableSystems",   s7_interior_rva::kGetReachableSystems,   kSigGetReachableSystems,   sizeof(kSigGetReachableSystems),   false },
    { "S7I2a_CanBuildOnPlanet",     s7_interior_rva::kCanBuildOnPlanet,      kSigCanBuildOnPlanet,      sizeof(kSigCanBuildOnPlanet),      false },
    { "S7I2b_AiEvalPlanetBuildings", s7_interior_rva::kAiEvalPlanetBuildings, kSigAiEvalPlanetBuildings, sizeof(kSigAiEvalPlanetBuildings), false },
};

// ============================================================================
// Function Pointer Typedefs (Audited Win64 ABI)
// ============================================================================

using FnGetReachableSystems = S7PdxSystemHopArray* (__fastcall*)(
    S7PdxSystemHopArray* out_arr,
    void*                fleet,
    uint32_t             unused_r8d);

using FnCanBuildOnPlanet = bool (__fastcall*)(
    const void* btype,
    const void* country,
    const void* planet,
    const void* zone,
    const void* existing_bldg,
    bool        skip_allow,
    bool        is_upgrade,
    void*       out_tooltip);

using FnAiEvalPlanetBuildings = void (__fastcall*)(
    void*       ai_ctx,
    const void* planet);

using FnCanFleetEnterSystem       = bool        (__fastcall*)(const void* fleet, const void* sys);
using FnCanFleetEnterUnexplored   = bool        (__fastcall*)(const void* fleet);
using FnIsSystemUnexplored        = bool        (__fastcall*)(const void* country, const void* sys);
using FnBypassCanBeUsedBy         = bool        (__fastcall*)(const void* bypass, const void* country);
using FnPdxMalloc                 = void*       (__fastcall*)(size_t bytes);
using FnPdxFree                   = void        (__fastcall*)(void* ptr);

using FnGetBranchOfficeOwner      = const void* (__fastcall*)(const void* planet);
using FnResolveOwnerIface         = void*       (__fastcall*)(uint64_t encoded_ref);
using FnIsPlanetUnderColonization = bool        (__fastcall*)(const void* planet);
using FnPlanetHasCapitalBuilding  = bool        (__fastcall*)(const void* planet, bool include_queue);
using FnBuildingHasPlanetCap      = bool        (__fastcall*)(const void* btype, const void* planet);
using FnBuildingGetPlanetCap      = int32_t     (__fastcall*)(const void* planet, const void* btype);
using FnPlanetCountBuilding       = int32_t     (__fastcall*)(const void* planet, const void* btype, bool inc_queue, uint32_t country_h, bool inc_upgrades);
using FnPlanetCountQueuedInZone   = int32_t     (__fastcall*)(const void* planet, const void* zone_slot, int32_t zero_arg, int32_t build_cat, uint32_t country_h);
using FnPlanetGetMaxZoneSlots     = int32_t     (__fastcall*)(const void* planet, const void* zone_slot, int32_t build_cat, const void* country);

struct PdxPtrArrayView {
    void*               vtable   = nullptr;
    const void* const*  data     = nullptr;
    int32_t             capacity = 0;
    int32_t             size     = 0;
};

// ============================================================================
// Per-Thread L1/L2-Resident Scratch & Lock-Free Telemetry
// ============================================================================

constexpr size_t   kTebTlsSlotsOffset = 0x1480u;
constexpr uint32_t kMaxS7Threads      = 256u;

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S7ThreadState {
    S7BfsScratch        bfs;

    // Cached validation of CBuildingTypeDatabase array (`[ai_ctx + 0x10]`)
    const void* const*  cached_btypes_data     = nullptr;
    int32_t             cached_btypes_size     = -1;
    bool                cached_btypes_cats_012 = false;
    bool                in_verify              = false;

    // S7I1 counters
    uint64_t            bfs_fast_calls                 = 0;
    uint64_t            bfs_fallback_calls             = 0;
    uint64_t            bfs_systems_emitted            = 0;
    uint64_t            bfs_clique_bp_skips            = 0;
    uint64_t            bfs_max_hops_early_breaks      = 0;

    // S7I2a counters
    uint64_t            can_build_tooltip_passthrough  = 0;
    uint64_t            can_build_fast_reject_flags    = 0;
    uint64_t            can_build_fast_reject_owner    = 0;
    uint64_t            can_build_fast_reject_colonize = 0;
    uint64_t            can_build_fast_reject_no_slots = 0;
    uint64_t            can_build_fast_reject_cap      = 0;
    uint64_t            can_build_forward_orig         = 0;

    // S7I2b counters
    uint64_t            colony_eval_calls              = 0;
    uint64_t            colony_eval_empty_skips        = 0;
    uint64_t            colony_eval_colonizing_skips   = 0;
    uint64_t            colony_eval_full_slots_skips   = 0;
    uint64_t            colony_eval_active_runs        = 0;
};

struct S7InteriorGlobalState {
    bool                        enabled           = false;
    bool                        installed         = false;
    bool                        bfs_on            = false;
    bool                        building_on       = false;
    uint32_t                    hooks_ok          = 0;
    uint32_t                    hooks_failed      = 0;
    uintptr_t                   exe_base          = 0;
    MtLogFn                     log_fn            = nullptr;

    DWORD                       tls_idx           = TLS_OUT_OF_INDEXES;
    bool                        fast_teb_tls      = false;
    S7ThreadState*              threads           = nullptr;
    volatile LONG               thread_count      = 0;
    S7ThreadState               fallback_tls{};

    // Original trampolines
    FnGetReachableSystems       orig_get_reachable_systems   = nullptr;
    FnCanBuildOnPlanet          orig_can_build_on_planet     = nullptr;
    FnAiEvalPlanetBuildings     orig_ai_eval_planet_bldgs    = nullptr;

    // Resolved internal game helpers
    FnCanFleetEnterSystem       fn_can_fleet_enter_sys       = nullptr;
    FnCanFleetEnterUnexplored   fn_can_fleet_unexplored      = nullptr;
    FnIsSystemUnexplored        fn_is_sys_unexplored         = nullptr;
    FnBypassCanBeUsedBy         fn_bypass_can_be_used_by     = nullptr;
    FnPdxMalloc                 fn_pdx_malloc                = nullptr;
    FnPdxFree                   fn_pdx_free                  = nullptr;

    FnGetBranchOfficeOwner      fn_get_branch_office_owner   = nullptr;
    FnResolveOwnerIface         fn_resolve_owner_iface       = nullptr;
    FnIsPlanetUnderColonization fn_is_under_colonization     = nullptr;
    FnPlanetHasCapitalBuilding  fn_has_capital_building      = nullptr;
    FnBuildingHasPlanetCap      fn_bldg_has_planet_cap       = nullptr;
    FnBuildingGetPlanetCap      fn_bldg_get_planet_cap       = nullptr;
    FnPlanetCountBuilding       fn_planet_count_bldg         = nullptr;
    FnPlanetCountQueuedInZone   fn_count_queued_in_zone      = nullptr;
    FnPlanetGetMaxZoneSlots     fn_get_max_zone_slots        = nullptr;

    // Shadow verification state
    uint64_t                    verify_limit                 = 0;
    std::atomic<uint64_t>       verify_checks{ 0 };
    std::atomic<uint64_t>       verify_mismatches{ 0 };
    std::atomic<uint32_t>       verify_logs_emitted{ 0 };
};
#pragma warning(pop)

S7InteriorGlobalState g_s7i;

static bool probe_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) {
        return false;
    }
    constexpr uintptr_t kSentinel = 0x57B07B5713572468ULL;
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    return check == kSentinel;
}

static inline S7ThreadState* get_s7_thread_state() noexcept {
    if (g_s7i.tls_idx == TLS_OUT_OF_INDEXES || g_s7i.threads == nullptr) {
        return nullptr;
    }
    void* raw = g_s7i.fast_teb_tls
        ? reinterpret_cast<void*>(__readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_s7i.tls_idx * 8u)))
        : TlsGetValue(g_s7i.tls_idx);
    if (raw != nullptr) {
        return static_cast<S7ThreadState*>(raw);
    }
    const LONG slot = InterlockedIncrement(&g_s7i.thread_count) - 1;
    if (slot < 0 || static_cast<uint32_t>(slot) >= kMaxS7Threads) {
        return nullptr;
    }
    S7ThreadState* ts = new (&g_s7i.threads[slot]) S7ThreadState();
    TlsSetValue(g_s7i.tls_idx, ts);
    return ts;
}

static inline bool should_verify_now(const S7ThreadState* ts) noexcept {
    if (g_s7i.verify_limit == 0u) {
        return false;
    }
    if (ts != nullptr && ts->in_verify) {
        return false;
    }
    return g_s7i.verify_checks.load(std::memory_order_relaxed) < g_s7i.verify_limit;
}

// ============================================================================
// Low-Level Clausewitz Pool & Virtual-Call Helpers
// ============================================================================

static inline const uint8_t* read_global_ptr(uint32_t rva) noexcept {
    return *reinterpret_cast<const uint8_t* const*>(g_s7i.exe_base + rva);
}

static inline void* read_global_mut_ptr(uint32_t rva) noexcept {
    return *reinterpret_cast<void* const*>(g_s7i.exe_base + rva);
}

// Virtual method slot 1 (`[*(uintptr_t*)obj + 8]`): Clausewitz `IsValid()`
static inline bool call_vtable_is_valid(const void* obj) noexcept {
    if (obj == nullptr) {
        return false;
    }
    const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(obj);
    using FnVt1 = bool (__fastcall*)(const void*);
    const FnVt1 fn = *reinterpret_cast<const FnVt1*>(vtbl + 0x08u);
    return fn(obj);
}

// Generic CEntityPool lookup matching Stellaris inline handle resolution:
//   idx = handle & 0x00FFFFFF;
//   if (pool && idx < pool->cap) { p = pool->slots[idx].ptr; if (p && *(uint32_t*)(p + handle_off) == handle) return p; }
//   return null_sentinel;
static inline void* resolve_pool_entity(
    const uint8_t* pool,
    void*          null_sentinel,
    uint32_t       handle,
    size_t         handle_off,
    uint32_t*      out_valid_idx = nullptr) noexcept
{
    if (pool != nullptr) {
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + s7_interior_rva::kPoolCapOff);
        const uint32_t idx = static_cast<uint32_t>(handle & s7_interior_rva::kHandleIndexMask);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + s7_interior_rva::kPoolSlotsOff);
            if (slots != nullptr) {
                void* ent = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (ent != nullptr &&
                    *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(ent) + handle_off) == handle)
                {
                    if (out_valid_idx != nullptr) {
                        *out_valid_idx = idx;
                    }
                    return ent;
                }
            }
        }
    }
    return null_sentinel;
}

// ============================================================================
// Live Game Adapters for S7I1 (0x0060e050) & S7I2 (0x004a83b0 / 0x00c68500)
// ============================================================================

struct LiveReachableBfsAdapter {
    const void*    fleet;
    const void*    owner_country;
    const uint8_t* gal_pool;
    void*          null_gal_obj;
    uint32_t       gal_cap;
    const uint8_t* bp_pool;
    void*          null_bp;
    const uint8_t* country_bp_cache_data;
    uint32_t       country_bp_cache_cnt;

    inline void get_hyperlane_handles(const void* sys, const uint32_t** out_ptr, int32_t* out_cnt) const noexcept {
        const auto* b = static_cast<const uint8_t*>(sys);
        *out_ptr = *reinterpret_cast<const uint32_t* const*>(b + s7_interior_rva::kGalObjAdjSysDataOff);
        *out_cnt = *reinterpret_cast<const int32_t*>(b + s7_interior_rva::kGalObjAdjSysCntOff);
    }

    inline void* resolve_system(uint32_t sys_h, uint32_t* out_slot) const noexcept {
        *out_slot = gal_cap; // fallback slot for null_gal_obj
        return resolve_pool_entity(gal_pool, null_gal_obj, sys_h, s7_interior_rva::kGalObjHandleOff, out_slot);
    }

    inline bool can_fleet_enter_system(const void* sys) const noexcept {
        return g_s7i.fn_can_fleet_enter_sys(fleet, sys);
    }

    inline bool can_fleet_enter_unexplored() const noexcept {
        return g_s7i.fn_can_fleet_unexplored(fleet);
    }

    inline bool is_system_unexplored(const void* sys) const noexcept {
        return g_s7i.fn_is_sys_unexplored(owner_country, sys);
    }

    inline void get_system_bypass_handles(const void* sys, const uint32_t** out_ptr, int32_t* out_cnt) const noexcept {
        const auto* b = static_cast<const uint8_t*>(sys);
        *out_ptr = *reinterpret_cast<const uint32_t* const*>(b + s7_interior_rva::kGalObjBpDataOff);
        *out_cnt = *reinterpret_cast<const int32_t*>(b + s7_interior_rva::kGalObjBpCntOff);
    }

    // Exact match to 0x0060e6b0..0x0060e729 and 0x0060e750..0x0060e7ca:
    //   1. Resolve bp in g_BypassPool (fallback g_NullBypass)
    //   2. bp->vt[1]() (IsValid)
    //   3. bp_idx < country->bp_cache_cnt ? country->bp_cache_data[bp_idx] != 0 : CBypass::CanBeUsedBy(bp, country)
    inline const void* resolve_valid_usable_bypass(uint32_t bp_h) const noexcept {
        const void* bp = resolve_pool_entity(bp_pool, null_bp, bp_h, s7_interior_rva::kBypassHandleOff, nullptr);
        if (!call_vtable_is_valid(bp)) {
            return nullptr;
        }
        const uint32_t bp_handle_field = *reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(bp) + s7_interior_rva::kBypassHandleOff);
        const uint32_t bp_idx = static_cast<uint32_t>(bp_handle_field & s7_interior_rva::kHandleIndexMask);
        bool usable = false;
        if (bp_idx < country_bp_cache_cnt && country_bp_cache_data != nullptr) {
            usable = (country_bp_cache_data[bp_idx] != 0u);
        } else {
            usable = g_s7i.fn_bypass_can_be_used_by(bp, owner_country);
        }
        return usable ? bp : nullptr;
    }

    inline void get_bypass_conn_handles(const void* bp, const uint32_t** out_ptr, int32_t* out_cnt) const noexcept {
        const auto* b = static_cast<const uint8_t*>(bp);
        *out_ptr = *reinterpret_cast<const uint32_t* const*>(b + s7_interior_rva::kBypassConnDataOff);
        *out_cnt = *reinterpret_cast<const int32_t*>(b + s7_interior_rva::kBypassConnCntOff);
    }

    inline uint32_t get_bypass_system_handle(const void* bp) const noexcept {
        return *reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(bp) + s7_interior_rva::kBypassSysHandleOff);
    }
};

struct LiveCanBuildAdapter {
    inline bool is_btype_valid(const void* btype) const noexcept {
        return call_vtable_is_valid(btype);
    }

    inline uint8_t get_btype_flags(const void* btype) const noexcept {
        return *reinterpret_cast<const uint8_t*>(
            static_cast<const uint8_t*>(btype) + s7_interior_rva::kBldgTypeFlagsOff);
    }

    inline int32_t get_btype_owner_cat(const void* btype) const noexcept {
        return *reinterpret_cast<const int32_t*>(
            static_cast<const uint8_t*>(btype) + s7_interior_rva::kBldgTypeOwnerCatOff);
    }

    inline const void* get_existing_bldg_type(const void* existing_bldg) const noexcept {
        return *reinterpret_cast<const void* const*>(
            static_cast<const uint8_t*>(existing_bldg) + s7_interior_rva::kBuildingTypePtrOff);
    }

    inline bool is_existing_bldg_valid(const void* existing_bldg) const noexcept {
        return call_vtable_is_valid(existing_bldg);
    }

    inline bool is_zone_slot_valid(const void* zone) const noexcept {
        return call_vtable_is_valid(zone);
    }

    inline uint32_t get_country_handle(const void* country) const noexcept {
        return *reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(country) + s7_interior_rva::kCountryHandleOff);
    }

    // Exact match to 0x00ef7190 (fast-paths `[planet + 0x7c] == 0` -> g_NullCountry in 1 load)
    inline const void* get_branch_office_owner(const void* planet) const noexcept {
        const int32_t cnt = *reinterpret_cast<const int32_t*>(
            static_cast<const uint8_t*>(planet) + s7_interior_rva::kPlanetBranchHoldingsCntOff);
        if (cnt <= 0) {
            return read_global_ptr(s7_interior_rva::kNullCountryPtr);
        }
        return g_s7i.fn_get_branch_office_owner(planet);
    }

    // Exact match to 0x004a86e1..0x004a86fa (`0x00deb860([planet+0x10f8])->vt[11](&owner_h)`)
    inline uint32_t get_planet_owner_handle(const void* planet) const noexcept {
        const uint64_t encoded_ref = *reinterpret_cast<const uint64_t*>(
            static_cast<const uint8_t*>(planet) + s7_interior_rva::kPlanetOwnerRefOff);
        void* owner_iface = g_s7i.fn_resolve_owner_iface(encoded_ref);
        uint32_t owner_h = 0u;
        if (owner_iface != nullptr) {
            const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(owner_iface);
            using FnGetOwnerHandle = void (__fastcall*)(void*, uint32_t*);
            const FnGetOwnerHandle fn = *reinterpret_cast<const FnGetOwnerHandle*>(vtbl + 0x58u);
            fn(owner_iface, &owner_h);
        }
        return owner_h;
    }

    // Exact match to 0x004a87c7..0x004a880a
    inline uint32_t get_country_overlord_handle_by_id(uint32_t country_h) const noexcept {
        const uint8_t* country_pool = read_global_ptr(s7_interior_rva::kCountryPoolPtr);
        void*          null_country = read_global_mut_ptr(s7_interior_rva::kNullCountryPtr);
        const void* c = resolve_pool_entity(
            country_pool, null_country, country_h, s7_interior_rva::kCountryHandleOff, nullptr);
        return *reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(c) + s7_interior_rva::kCountryOverlordHandleOff);
    }

    inline bool is_planet_under_colonization(const void* planet) const noexcept {
        return g_s7i.fn_is_under_colonization(planet);
    }

    // Exact match to 0x00eec68b..0x00eec729 for regular building slots (`build_cat == 0, !has_existing`)
    inline bool zone_slot_has_free_regular_capacity(
        const void* planet,
        const void* zone_slot,
        const void* country,
        uint32_t    country_h) const noexcept
    {
        const int32_t cur_built = *reinterpret_cast<const int32_t*>(
            static_cast<const uint8_t*>(zone_slot) + s7_interior_rva::kZoneSlotBldgsCntOff);
        const int32_t max_slots = g_s7i.fn_get_max_zone_slots(planet, zone_slot, 0, country);
        if (cur_built >= max_slots) {
            return false; // cur_queued >= 0 always -> cur_built + cur_queued >= max_slots
        }
        const uint32_t q_country_h = (country != nullptr) ? country_h : 0xFFFFFFFFu;
        const int32_t cur_queued = g_s7i.fn_count_queued_in_zone(planet, zone_slot, 0, 0, q_country_h);
        return (cur_built + cur_queued) < max_slots;
    }

    // Exact match to 0x00f80700..0x00f80886 + 0x00eec68b..0x00eec729:
    // Returns true iff at least one valid CZoneSlot across `planet->districts` has
    // `cur_built + cur_queued < max_slots` for `build_cat == 0`.
    inline bool planet_has_any_free_regular_zone_slot(
        const void* planet,
        const void* country,
        uint32_t    country_h) const noexcept
    {
        const auto* p_b = static_cast<const uint8_t*>(planet);
        const uint32_t* d_ptr = *reinterpret_cast<const uint32_t* const*>(p_b + s7_interior_rva::kPlanetDistrictsDataOff);
        const int32_t   d_cnt = *reinterpret_cast<const int32_t*>(p_b + s7_interior_rva::kPlanetDistrictsCntOff);
        if (d_ptr == nullptr || d_cnt <= 0) {
            return false;
        }

        const uint8_t* dist_pool      = read_global_ptr(s7_interior_rva::kDistrictPoolPtr);
        void*          null_dist      = read_global_mut_ptr(s7_interior_rva::kNullDistrictPtr);
        const uint8_t* zlink_pool     = read_global_ptr(s7_interior_rva::kZoneLinkPoolPtr);
        void*          null_zlink     = read_global_mut_ptr(s7_interior_rva::kNullZoneLinkPtr);
        const uint8_t* zslot_pool     = read_global_ptr(s7_interior_rva::kZoneSlotPoolPtr);
        void*          null_zslot     = read_global_mut_ptr(s7_interior_rva::kNullZoneSlotPtr);

        for (int32_t di = 0; di < d_cnt; ++di) {
            const void* dist = resolve_pool_entity(
                dist_pool, null_dist, d_ptr[di], s7_interior_rva::kDistrictHandleOff, nullptr);
            const auto* d_b = static_cast<const uint8_t*>(dist);
            const uint32_t* z_ptr = *reinterpret_cast<const uint32_t* const*>(d_b + s7_interior_rva::kDistrictZonesDataOff);
            const int32_t   z_cnt = *reinterpret_cast<const int32_t*>(d_b + s7_interior_rva::kDistrictZonesCntOff);
            if (z_ptr == nullptr || z_cnt <= 0) {
                continue;
            }
            for (int32_t zi = 0; zi < z_cnt; ++zi) {
                const void* zlink = resolve_pool_entity(
                    zlink_pool, null_zlink, z_ptr[zi], s7_interior_rva::kZoneLinkHandleOff, nullptr);
                const uint32_t zslot_h = *reinterpret_cast<const uint32_t*>(
                    static_cast<const uint8_t*>(zlink) + s7_interior_rva::kZoneLinkSlotHandleOff);
                const void* zslot = resolve_pool_entity(
                    zslot_pool, null_zslot, zslot_h, s7_interior_rva::kZoneSlotHandleOff, nullptr);
                if (!call_vtable_is_valid(zslot)) {
                    continue;
                }
                if (zone_slot_has_free_regular_capacity(planet, zslot, country, country_h)) {
                    return true;
                }
            }
        }
        return false;
    }

    inline bool planet_has_capital_building(const void* planet) const noexcept {
        return g_s7i.fn_has_capital_building(planet, true);
    }

    inline bool btype_has_planet_cap(const void* btype, const void* planet) const noexcept {
        return g_s7i.fn_bldg_has_planet_cap(btype, planet);
    }

    inline int32_t btype_get_planet_cap(const void* planet, const void* btype) const noexcept {
        return g_s7i.fn_bldg_get_planet_cap(planet, btype);
    }

    inline int32_t planet_count_building(const void* planet, const void* btype, uint32_t country_h) const noexcept {
        return g_s7i.fn_planet_count_bldg(planet, btype, true, country_h, true);
    }
};

// ============================================================================
// Hook 1 (S7I1): 0x0060e050 — GetReachableSystemsForCivilianFleet
// ============================================================================

static S7PdxSystemHopArray* __fastcall hk_get_reachable_systems(
    S7PdxSystemHopArray* out_arr,
    void*                fleet,
    uint32_t             unused_r8d)
{
    S7ThreadState* ts = get_s7_thread_state();
    if (out_arr == nullptr || fleet == nullptr || ts == nullptr) {
        if (ts != nullptr) {
            ++ts->bfs_fallback_calls;
        } else {
            ++g_s7i.fallback_tls.bfs_fallback_calls;
        }
        return g_s7i.orig_get_reachable_systems(out_arr, fleet, unused_r8d);
    }

    const uint8_t* gal_pool     = read_global_ptr(s7_interior_rva::kGalObjPoolPtr);
    void*          null_gal_obj = read_global_mut_ptr(s7_interior_rva::kNullGalObjPtr);
    const uint8_t* country_pool = read_global_ptr(s7_interior_rva::kCountryPoolPtr);
    void*          null_country = read_global_mut_ptr(s7_interior_rva::kNullCountryPtr);
    const uint8_t* bp_pool      = read_global_ptr(s7_interior_rva::kBypassPoolPtr);
    void*          null_bp      = read_global_mut_ptr(s7_interior_rva::kNullBypassPtr);

    const uint32_t gal_cap = (gal_pool != nullptr)
        ? *reinterpret_cast<const uint32_t*>(gal_pool + s7_interior_rva::kPoolCapOff)
        : 0u;
    const uint32_t bp_cap = (bp_pool != nullptr)
        ? *reinterpret_cast<const uint32_t*>(bp_pool + s7_interior_rva::kPoolCapOff)
        : 0u;

    if (null_gal_obj == nullptr || null_country == nullptr || null_bp == nullptr ||
        gal_cap > s7_interior_rva::kMaxBfsPoolSlots ||
        bp_cap  > s7_interior_rva::kMaxBfsPoolSlots)
    {
        ++ts->bfs_fallback_calls;
        return g_s7i.orig_get_reachable_systems(out_arr, fleet, unused_r8d);
    }

    // 1. Read max_hops (`[0x0335a884]`, NGameplay::STATION_BUILD_DISTANCE_MAX)
    const int32_t max_hops = *reinterpret_cast<const int32_t*>(
        g_s7i.exe_base + s7_interior_rva::kStationBuildDistMaxGlobal);

    // 2. Extract starting system (`[fleet+0x690] == 4 ? [fleet+0x5e0] : [fleet+0x5a8]`)
    const auto* f_b = static_cast<const uint8_t*>(fleet);
    const int32_t move_state = *reinterpret_cast<const int32_t*>(f_b + s7_interior_rva::kFleetMoveStateOff);
    const uint32_t start_sys_h = (move_state == 4)
        ? *reinterpret_cast<const uint32_t*>(f_b + s7_interior_rva::kFleetAltSysHandleOff)
        : *reinterpret_cast<const uint32_t*>(f_b + s7_interior_rva::kFleetCurSysHandleOff);

    uint32_t start_slot = gal_cap;
    void* start_sys = resolve_pool_entity(
        gal_pool, null_gal_obj, start_sys_h, s7_interior_rva::kGalObjHandleOff, &start_slot);

    // 3. Resolve fleet owner country (`[fleet + 0x448]`)
    const uint32_t owner_h = *reinterpret_cast<const uint32_t*>(f_b + s7_interior_rva::kFleetOwnerHandleOff);
    const void* owner_country = resolve_pool_entity(
        country_pool, null_country, owner_h, s7_interior_rva::kCountryHandleOff, nullptr);
    const auto* c_b = static_cast<const uint8_t*>(owner_country);

    LiveReachableBfsAdapter adapter{};
    adapter.fleet                 = fleet;
    adapter.owner_country         = owner_country;
    adapter.gal_pool              = gal_pool;
    adapter.null_gal_obj          = null_gal_obj;
    adapter.gal_cap               = gal_cap;
    adapter.bp_pool               = bp_pool;
    adapter.null_bp               = null_bp;
    adapter.country_bp_cache_data = *reinterpret_cast<const uint8_t* const*>(c_b + s7_interior_rva::kCountryBpCacheDataOff);
    adapter.country_bp_cache_cnt  = *reinterpret_cast<const uint32_t*>(c_b + s7_interior_rva::kCountryBpCacheCntOff);

    // 4. Run O(N + E_unique) generation-stamped BFS
    s7_run_reachable_systems_bfs(
        ts->bfs,
        gal_cap,
        bp_cap,
        max_hops,
        start_sys,
        start_slot,
        adapter);

    const int32_t count = static_cast<int32_t>(ts->bfs.result.size());
    const size_t  alloc_bytes = static_cast<size_t>(count) * sizeof(S7SystemHopEntry);
    S7SystemHopEntry* buf = nullptr;
    if (count > 0) {
        buf = static_cast<S7SystemHopEntry*>(g_s7i.fn_pdx_malloc(alloc_bytes));
        if (buf == nullptr) {
            ++ts->bfs_fallback_calls;
            return g_s7i.orig_get_reachable_systems(out_arr, fleet, unused_r8d);
        }
        std::memcpy(buf, ts->bfs.result.data(), alloc_bytes);
    }

    out_arr->vtable   = reinterpret_cast<void*>(g_s7i.exe_base + s7_interior_rva::kPdxSystemHopArrVtable);
    out_arr->data     = buf;
    out_arr->capacity = count;
    out_arr->size     = count;

    ++ts->bfs_fast_calls;
    ts->bfs_systems_emitted += static_cast<uint64_t>(count);
    ts->bfs_clique_bp_skips += ts->bfs.last_clique_skips;
    if (ts->bfs.last_hit_max_hops_stop) {
        ++ts->bfs_max_hops_early_breaks;
    }

    // 5. Optional live shadow verification (`MTS_S7_INTERIOR_VERIFY`)
    if (should_verify_now(ts)) {
        ts->in_verify = true;
        S7PdxSystemHopArray ref_arr{};
        g_s7i.orig_get_reachable_systems(&ref_arr, fleet, unused_r8d);
        ts->in_verify = false;

        g_s7i.verify_checks.fetch_add(1u, std::memory_order_relaxed);
        bool match = (out_arr->size == ref_arr.size);
        int32_t bad_idx = -1;
        if (match) {
            for (int32_t i = 0; i < ref_arr.size; ++i) {
                if (out_arr->data[i].sys != ref_arr.data[i].sys ||
                    out_arr->data[i].hops != ref_arr.data[i].hops)
                {
                    match   = false;
                    bad_idx = i;
                    break;
                }
            }
        }

        if (!match) {
            g_s7i.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            if (g_s7i.log_fn != nullptr &&
                g_s7i.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 16u)
            {
                g_s7i.log_fn(
                    "[stellaris_mt] OPT_S7_INTERIOR VERIFY MISMATCH [S7I1 BFS]: "
                    "fast_n=%d ref_n=%d bad_idx=%d max_hops=%d",
                    out_arr->size, ref_arr.size, bad_idx, max_hops);
            }
            if (out_arr->data != nullptr) {
                g_s7i.fn_pdx_free(out_arr->data);
            }
            *out_arr = ref_arr;
            return out_arr;
        }

        if (ref_arr.data != nullptr) {
            g_s7i.fn_pdx_free(ref_arr.data);
        }
    }

    return out_arr;
}

// ============================================================================
// Hook 2a (S7I2a): 0x004a83b0 — CBuildingType::CanBuildOnPlanet
// ============================================================================

static bool __fastcall hk_can_build_on_planet(
    const void* btype,
    const void* country,
    const void* planet,
    const void* zone,
    const void* existing_bldg,
    bool        skip_allow,
    bool        is_upgrade,
    void*       out_tooltip)
{
    S7ThreadState* ts = get_s7_thread_state();
    S7ThreadState& st = (ts != nullptr) ? *ts : g_s7i.fallback_tls;

    // UI tooltip callers (`out_tooltip != nullptr`) or recursive shadow-verify calls
    // always pass straight through to vanilla `0x004a83b0` untouched.
    if (out_tooltip != nullptr || btype == nullptr || country == nullptr || planet == nullptr || st.in_verify) {
        if (out_tooltip != nullptr) {
            ++st.can_build_tooltip_passthrough;
        }
        return g_s7i.orig_can_build_on_planet(
            btype, country, planet, zone, existing_bldg, skip_allow, is_upgrade, out_tooltip);
    }

    LiveCanBuildAdapter adapter{};
    const S7CanBuildPrecheckVerdict verdict = s7_eval_can_build_precheck(
        btype, country, planet, zone, existing_bldg, is_upgrade, adapter);

    if (verdict != S7CanBuildPrecheckVerdict::PassToOriginal) {
        switch (verdict) {
            case S7CanBuildPrecheckVerdict::RejectInvalidOrFlags:
                ++st.can_build_fast_reject_flags;
                break;
            case S7CanBuildPrecheckVerdict::RejectOwnerCategory:
                ++st.can_build_fast_reject_owner;
                break;
            case S7CanBuildPrecheckVerdict::RejectUnderColonization:
                ++st.can_build_fast_reject_colonize;
                break;
            case S7CanBuildPrecheckVerdict::RejectNoFreeZoneSlots:
                ++st.can_build_fast_reject_no_slots;
                break;
            case S7CanBuildPrecheckVerdict::RejectCapitalOrPlanetCap:
                ++st.can_build_fast_reject_cap;
                break;
            default:
                break;
        }

        if (should_verify_now(ts)) {
            if (ts != nullptr) {
                ts->in_verify = true;
            }
            const bool ref_ok = g_s7i.orig_can_build_on_planet(
                btype, country, planet, zone, existing_bldg, skip_allow, is_upgrade, nullptr);
            if (ts != nullptr) {
                ts->in_verify = false;
            }
            g_s7i.verify_checks.fetch_add(1u, std::memory_order_relaxed);
            if (ref_ok) {
                g_s7i.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                if (g_s7i.log_fn != nullptr &&
                    g_s7i.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 16u)
                {
                    g_s7i.log_fn(
                        "[stellaris_mt] OPT_S7_INTERIOR VERIFY MISMATCH [S7I2a CanBuild]: "
                        "verdict=%u expected false, orig returned true!",
                        static_cast<unsigned>(verdict));
                }
                return true;
            }
        }
        return false;
    }

    ++st.can_build_forward_orig;
    return g_s7i.orig_can_build_on_planet(
        btype, country, planet, zone, existing_bldg, skip_allow, is_upgrade, nullptr);
}

// ============================================================================
// Hook 2b (S7I2b): 0x00c68500 — CAIColonyBuildingEvalLambda
// ============================================================================

static bool check_all_btypes_standard_cats_012(
    S7ThreadState*         ts,
    const PdxPtrArrayView* btypes_arr) noexcept
{
    if (ts != nullptr &&
        ts->cached_btypes_data == btypes_arr->data &&
        ts->cached_btypes_size == btypes_arr->size)
    {
        return ts->cached_btypes_cats_012;
    }
    bool ok = true;
    for (int32_t i = 0; i < btypes_arr->size; ++i) {
        const void* bt = btypes_arr->data[i];
        if (bt == nullptr) {
            continue;
        }
        const uint8_t flags = *reinterpret_cast<const uint8_t*>(
            static_cast<const uint8_t*>(bt) + s7_interior_rva::kBldgTypeFlagsOff);
        if ((flags & s7_interior_rva::kBldgFlagCanDirectBuild) == 0u) {
            continue;
        }
        const uint32_t cat = *reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(bt) + s7_interior_rva::kBldgTypeOwnerCatOff);
        if (cat > 2u) {
            ok = false;
            break;
        }
    }
    if (ts != nullptr) {
        ts->cached_btypes_data     = btypes_arr->data;
        ts->cached_btypes_size     = btypes_arr->size;
        ts->cached_btypes_cats_012 = ok;
    }
    return ok;
}

static void verify_colony_skip_against_orig(
    S7ThreadState*         ts,
    void*                  ai_ctx,
    const PdxPtrArrayView* btypes_arr,
    const void*            country,
    const void*            planet,
    const char*            reason_tag) noexcept
{
    if (ts != nullptr) {
        ts->in_verify = true;
    }
    const void* null_zone = read_global_ptr(s7_interior_rva::kNullZoneSlotPtr);
    const void* null_bldg = read_global_ptr(s7_interior_rva::kNullBuildingPtr);
    bool any_buildable = false;
    for (int32_t i = 0; i < btypes_arr->size; ++i) {
        const void* bt = btypes_arr->data[i];
        if (bt != nullptr &&
            g_s7i.orig_can_build_on_planet(bt, country, planet, null_zone, null_bldg, false, false, nullptr))
        {
            any_buildable = true;
            break;
        }
    }
    g_s7i.verify_checks.fetch_add(1u, std::memory_order_relaxed);
    if (any_buildable) {
        g_s7i.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
        if (g_s7i.log_fn != nullptr &&
            g_s7i.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 16u)
        {
            g_s7i.log_fn(
                "[stellaris_mt] OPT_S7_INTERIOR VERIFY MISMATCH [S7I2b ColonySkip %s]: "
                "a CBuildingType passed orig_can_build_on_planet!",
                reason_tag);
        }
        g_s7i.orig_ai_eval_planet_bldgs(ai_ctx, planet);
    }
    if (ts != nullptr) {
        ts->in_verify = false;
    }
}

static void __fastcall hk_ai_eval_planet_buildings(void* ai_ctx, const void* planet) {
    S7ThreadState* ts = get_s7_thread_state();
    S7ThreadState& st = (ts != nullptr) ? *ts : g_s7i.fallback_tls;
    ++st.colony_eval_calls;

    if (ai_ctx == nullptr || planet == nullptr || st.in_verify) {
        ++st.colony_eval_active_runs;
        g_s7i.orig_ai_eval_planet_bldgs(ai_ctx, planet);
        return;
    }

    const auto* ctx_b = static_cast<const uint8_t*>(ai_ctx);
    const auto* btypes_arr = *reinterpret_cast<const PdxPtrArrayView* const*>(
        ctx_b + s7_interior_rva::kAiBuildCtxTypesArrPtrOff);
    if (btypes_arr == nullptr || btypes_arr->data == nullptr || btypes_arr->size <= 0) {
        ++st.colony_eval_empty_skips;
        return;
    }

    const void* country = *reinterpret_cast<const void* const*>(
        ctx_b + s7_interior_rva::kAiBuildCtxCountryPtrOff);
    if (country == nullptr) {
        ++st.colony_eval_active_runs;
        g_s7i.orig_ai_eval_planet_bldgs(ai_ctx, planet);
        return;
    }

    LiveCanBuildAdapter adapter{};

    // Fast-Skip 1: Planet is currently under colonization -> 0x004a83b0 rejects 100% of buildings
    if (adapter.is_planet_under_colonization(planet)) {
        ++st.colony_eval_colonizing_skips;
        if (should_verify_now(ts)) {
            verify_colony_skip_against_orig(ts, ai_ctx, btypes_arr, country, planet, "colonizing");
        }
        return;
    }

    // Fast-Skip 2: Own colony with zero free regular zone building slots, no corporate
    // branch office owned by `country` on `planet`, and `country` not overlord of itself.
    const uint32_t country_h      = adapter.get_country_handle(country);
    const uint32_t planet_owner_h = adapter.get_planet_owner_handle(planet);
    if (planet_owner_h == country_h) {
        const uint32_t self_overlord_h = *reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(country) + s7_interior_rva::kCountryOverlordHandleOff);
        if (self_overlord_h != country_h &&
            adapter.get_branch_office_owner(planet) != country &&
            check_all_btypes_standard_cats_012(ts, btypes_arr) &&
            !adapter.planet_has_any_free_regular_zone_slot(planet, country, country_h))
        {
            ++st.colony_eval_full_slots_skips;
            if (should_verify_now(ts)) {
                verify_colony_skip_against_orig(ts, ai_ctx, btypes_arr, country, planet, "full_slots");
            }
            return;
        }
    }

    ++st.colony_eval_active_runs;
    g_s7i.orig_ai_eval_planet_bldgs(ai_ctx, planet);
}

} // namespace

// ============================================================================
// Public Helpers, Verification Table & Stats Snapshot
// ============================================================================

uint64_t parse_s7_interior_verify_limit(const wchar_t* value) {
    if (value == nullptr) {
        return 0u;
    }
    while (*value == L' ' || *value == L'\t') {
        ++value;
    }
    if (*value == L'\0' ||
        _wcsicmp(value, L"0") == 0 ||
        _wcsicmp(value, L"false") == 0 ||
        _wcsicmp(value, L"off") == 0 ||
        _wcsicmp(value, L"no") == 0)
    {
        return 0u;
    }
    if (_wcsicmp(value, L"all") == 0 || _wcsicmp(value, L"max") == 0) {
        return UINT64_MAX;
    }
    if (_wcsicmp(value, L"1") == 0 ||
        _wcsicmp(value, L"true") == 0 ||
        _wcsicmp(value, L"on") == 0 ||
        _wcsicmp(value, L"yes") == 0)
    {
        return 512u;
    }
    wchar_t* endp = nullptr;
    const unsigned long long parsed = std::wcstoull(value, &endp, 10);
    if (endp == value) {
        return 0u;
    }
    return static_cast<uint64_t>(parsed);
}

size_t get_s7_interior_verify_table(const S7InteriorVerifyEntry** out_entries) {
    if (out_entries != nullptr) {
        *out_entries = kS7InteriorVerifyTable;
    }
    return sizeof(kS7InteriorVerifyTable) / sizeof(kS7InteriorVerifyTable[0]);
}

S7InteriorStatsSnapshot get_opt_s7_interior_stats() {
    S7InteriorStatsSnapshot s{};
    s.enabled           = g_s7i.enabled;
    s.installed         = g_s7i.installed;
    s.bfs_on            = g_s7i.bfs_on;
    s.building_on       = g_s7i.building_on;
    s.hooks_ok          = g_s7i.hooks_ok;
    s.hooks_failed      = g_s7i.hooks_failed;
    s.verify_limit      = g_s7i.verify_limit;
    s.verify_checks     = g_s7i.verify_checks.load(std::memory_order_relaxed);
    s.verify_mismatches = g_s7i.verify_mismatches.load(std::memory_order_relaxed);

    auto accum = [&](const S7ThreadState& t) {
        s.bfs_fast_calls                 += t.bfs_fast_calls;
        s.bfs_fallback_calls             += t.bfs_fallback_calls;
        s.bfs_systems_emitted            += t.bfs_systems_emitted;
        s.bfs_clique_bp_skips            += t.bfs_clique_bp_skips;
        s.bfs_max_hops_early_breaks      += t.bfs_max_hops_early_breaks;

        s.can_build_tooltip_passthrough  += t.can_build_tooltip_passthrough;
        s.can_build_fast_reject_flags    += t.can_build_fast_reject_flags;
        s.can_build_fast_reject_owner    += t.can_build_fast_reject_owner;
        s.can_build_fast_reject_colonize += t.can_build_fast_reject_colonize;
        s.can_build_fast_reject_no_slots += t.can_build_fast_reject_no_slots;
        s.can_build_fast_reject_cap      += t.can_build_fast_reject_cap;
        s.can_build_forward_orig         += t.can_build_forward_orig;

        s.colony_eval_calls              += t.colony_eval_calls;
        s.colony_eval_empty_skips        += t.colony_eval_empty_skips;
        s.colony_eval_colonizing_skips   += t.colony_eval_colonizing_skips;
        s.colony_eval_full_slots_skips   += t.colony_eval_full_slots_skips;
        s.colony_eval_active_runs        += t.colony_eval_active_runs;
    };

    accum(g_s7i.fallback_tls);
    if (g_s7i.threads != nullptr) {
        const LONG raw_cnt = g_s7i.thread_count;
        const uint32_t nt = (raw_cnt > 0)
            ? (std::min<uint32_t>)(static_cast<uint32_t>(raw_cnt), kMaxS7Threads)
            : 0u;
        for (uint32_t i = 0u; i < nt; ++i) {
            accum(g_s7i.threads[i]);
        }
    }
    return s;
}

// ============================================================================
// Stage 7B MtModule Lifecycle Entry Points
// ============================================================================

OptModuleResult init_opt_s7_interior(const MtContext& ctx) {
    OptModuleResult res{};
    res.name    = "opt_s7_interior";
    res.enabled = mts_env_bool(L"MTS_OPT_S7_INTERIOR", true);

    g_s7i.enabled           = res.enabled;
    g_s7i.installed         = false;
    g_s7i.bfs_on            = false;
    g_s7i.building_on       = false;
    g_s7i.hooks_ok          = 0u;
    g_s7i.hooks_failed      = 0u;
    g_s7i.exe_base          = ctx.exe_base;
    g_s7i.log_fn            = ctx.log_fn;
    g_s7i.verify_checks.store(0u, std::memory_order_relaxed);
    g_s7i.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s7i.verify_logs_emitted.store(0u, std::memory_order_relaxed);
    g_s7i.fallback_tls      = S7ThreadState{};

    wchar_t verify_buf[64] = {};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_S7_INTERIOR_VERIFY", verify_buf, 64u);
    g_s7i.verify_limit = (vlen > 0u && vlen < 64u) ? parse_s7_interior_verify_limit(verify_buf) : 0u;

    if (!res.enabled) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S7_INTERIOR=0)");
        return res;
    }

    if (ctx.exe_base == 0u) {
        res.hooks_failed = 1u;
        g_s7i.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "aborted (exe_base == 0)");
        return res;
    }

    const bool want_bfs      = mts_env_bool(L"MTS_OPT_S7_INTERIOR_BFS", true);
    const bool want_building = mts_env_bool(L"MTS_OPT_S7_INTERIOR_BUILDING", true);
    if (!want_bfs && !want_building) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled (all S7B sub-toggles 0)");
        return res;
    }

    // Allocate Win32 TLS slot and per-thread state slab
    g_s7i.tls_idx = TlsAlloc();
    if (g_s7i.tls_idx == TLS_OUT_OF_INDEXES) {
        res.hooks_failed = 1u;
        g_s7i.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "TlsAlloc failed");
        return res;
    }
    g_s7i.fast_teb_tls = probe_fast_teb_tls(g_s7i.tls_idx);
    g_s7i.thread_count = 0;
    g_s7i.threads = static_cast<S7ThreadState*>(
        VirtualAlloc(nullptr, sizeof(S7ThreadState) * kMaxS7Threads, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (g_s7i.threads == nullptr) {
        TlsFree(g_s7i.tls_idx);
        g_s7i.tls_idx = TLS_OUT_OF_INDEXES;
        res.hooks_failed = 1u;
        g_s7i.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "VirtualAlloc failed for S7ThreadState slab");
        return res;
    }

    // Bind audited internal game function pointers
    const uintptr_t base = ctx.exe_base;
    g_s7i.fn_can_fleet_enter_sys   = reinterpret_cast<FnCanFleetEnterSystem>(base + s7_interior_rva::kCanFleetEnterSystem);
    g_s7i.fn_can_fleet_unexplored  = reinterpret_cast<FnCanFleetEnterUnexplored>(base + s7_interior_rva::kCanFleetEnterUnexplored);
    g_s7i.fn_is_sys_unexplored     = reinterpret_cast<FnIsSystemUnexplored>(base + s7_interior_rva::kIsSystemUnexplored);
    g_s7i.fn_bypass_can_be_used_by = reinterpret_cast<FnBypassCanBeUsedBy>(base + s7_interior_rva::kBypassCanBeUsedBy);
    g_s7i.fn_pdx_malloc            = reinterpret_cast<FnPdxMalloc>(base + s7_interior_rva::kPdxMalloc);
    g_s7i.fn_pdx_free              = reinterpret_cast<FnPdxFree>(base + s7_interior_rva::kPdxFree);

    g_s7i.fn_get_branch_office_owner = reinterpret_cast<FnGetBranchOfficeOwner>(base + s7_interior_rva::kGetBranchOfficeOwner);
    g_s7i.fn_resolve_owner_iface     = reinterpret_cast<FnResolveOwnerIface>(base + s7_interior_rva::kResolveOwnerIface);
    g_s7i.fn_is_under_colonization   = reinterpret_cast<FnIsPlanetUnderColonization>(base + s7_interior_rva::kIsPlanetUnderColonization);
    g_s7i.fn_has_capital_building    = reinterpret_cast<FnPlanetHasCapitalBuilding>(base + s7_interior_rva::kPlanetHasCapitalBuilding);
    g_s7i.fn_bldg_has_planet_cap     = reinterpret_cast<FnBuildingHasPlanetCap>(base + s7_interior_rva::kBuildingHasPlanetCap);
    g_s7i.fn_bldg_get_planet_cap     = reinterpret_cast<FnBuildingGetPlanetCap>(base + s7_interior_rva::kBuildingGetPlanetCap);
    g_s7i.fn_planet_count_bldg       = reinterpret_cast<FnPlanetCountBuilding>(base + s7_interior_rva::kPlanetCountBuilding);
    g_s7i.fn_count_queued_in_zone    = reinterpret_cast<FnPlanetCountQueuedInZone>(base + s7_interior_rva::kPlanetCountQueuedInZone);
    g_s7i.fn_get_max_zone_slots      = reinterpret_cast<FnPlanetGetMaxZoneSlots>(base + s7_interior_rva::kPlanetGetMaxZoneSlots);

    const HookTxMark tx = mts_hook_tx_begin();

    if (want_bfs) {
        void* orig_bfs = nullptr;
        if (mts_install_detour(
                "S7I1_GetReachableSystems",
                base + s7_interior_rva::kGetReachableSystems,
                reinterpret_cast<void*>(&hk_get_reachable_systems),
                &orig_bfs,
                kSigGetReachableSystems,
                sizeof(kSigGetReachableSystems)))
        {
            g_s7i.orig_get_reachable_systems = reinterpret_cast<FnGetReachableSystems>(orig_bfs);
            g_s7i.bfs_on = true;
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    }

    if (want_building) {
        void* orig_cb = nullptr;
        const bool ok_cb = mts_install_detour(
            "S7I2a_CanBuildOnPlanet",
            base + s7_interior_rva::kCanBuildOnPlanet,
            reinterpret_cast<void*>(&hk_can_build_on_planet),
            &orig_cb,
            kSigCanBuildOnPlanet,
            sizeof(kSigCanBuildOnPlanet));
        if (ok_cb) {
            g_s7i.orig_can_build_on_planet = reinterpret_cast<FnCanBuildOnPlanet>(orig_cb);
            ++res.hooks_ok;

            void* orig_eval = nullptr;
            if (mts_install_detour(
                    "S7I2b_AiEvalPlanetBuildings",
                    base + s7_interior_rva::kAiEvalPlanetBuildings,
                    reinterpret_cast<void*>(&hk_ai_eval_planet_buildings),
                    &orig_eval,
                    kSigAiEvalPlanetBuildings,
                    sizeof(kSigAiEvalPlanetBuildings)))
            {
                g_s7i.orig_ai_eval_planet_bldgs = reinterpret_cast<FnAiEvalPlanetBuildings>(orig_eval);
                ++res.hooks_ok;
            } else {
                ++res.hooks_failed;
            }
            g_s7i.building_on = true;
        } else {
            ++res.hooks_failed;
        }
    }

    if (res.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s7i.orig_get_reachable_systems = nullptr;
        g_s7i.orig_can_build_on_planet   = nullptr;
        g_s7i.orig_ai_eval_planet_bldgs  = nullptr;
        g_s7i.bfs_on                     = false;
        g_s7i.building_on                = false;
        res.hooks_ok                     = 0u;
    }

    g_s7i.hooks_ok     = res.hooks_ok;
    g_s7i.hooks_failed = res.hooks_failed;
    res.installed      = (res.hooks_ok > 0u && res.hooks_failed == 0u);
    g_s7i.installed    = res.installed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "installed=%s hooks=%u/%u bfs=%d building=%d fast_tls=%d verify=%llu",
        res.installed ? "yes" : "no",
        res.hooks_ok,
        res.hooks_ok + res.hooks_failed,
        g_s7i.bfs_on ? 1 : 0,
        g_s7i.building_on ? 1 : 0,
        g_s7i.fast_teb_tls ? 1 : 0,
        static_cast<unsigned long long>(g_s7i.verify_limit));

    if (ctx.log_fn != nullptr) {
        ctx.log_fn("[stellaris_mt] OPT_S7_INTERIOR: %s", res.summary);
    }
    return res;
}

void shutdown_opt_s7_interior(bool process_terminating) {
    if (!g_s7i.enabled) {
        return;
    }
    if (!process_terminating) {
        if (g_s7i.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_s7i.tls_idx);
            g_s7i.tls_idx = TLS_OUT_OF_INDEXES;
        }
        if (g_s7i.threads != nullptr) {
            const uint32_t nt = (std::min<uint32_t>)(
                static_cast<uint32_t>(InterlockedExchange(&g_s7i.thread_count, 0)),
                kMaxS7Threads);
            for (uint32_t i = 0u; i < nt; ++i) {
                g_s7i.threads[i].~S7ThreadState();
            }
            VirtualFree(g_s7i.threads, 0u, MEM_RELEASE);
            g_s7i.threads = nullptr;
        }
    }
    g_s7i.installed   = false;
    g_s7i.bfs_on      = false;
    g_s7i.building_on = false;
}

void append_opt_s7_interior_json(char* buf, size_t buf_cap, size_t* pos) {
    const S7InteriorStatsSnapshot s = get_opt_s7_interior_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"installed\": %s, \"bfs_on\": %s, \"building_on\": %s, "
        "\"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"bfs_fast_calls\": %llu, \"bfs_fallback_calls\": %llu, "
        "\"bfs_systems_emitted\": %llu, \"bfs_clique_bp_skips\": %llu, "
        "\"bfs_max_hops_early_breaks\": %llu, "
        "\"can_build_tooltip_passthrough\": %llu, "
        "\"can_build_fast_reject_flags\": %llu, \"can_build_fast_reject_owner\": %llu, "
        "\"can_build_fast_reject_colonize\": %llu, \"can_build_fast_reject_no_slots\": %llu, "
        "\"can_build_fast_reject_cap\": %llu, \"can_build_forward_orig\": %llu, "
        "\"colony_eval_calls\": %llu, \"colony_eval_empty_skips\": %llu, "
        "\"colony_eval_colonizing_skips\": %llu, \"colony_eval_full_slots_skips\": %llu, "
        "\"colony_eval_active_runs\": %llu, "
        "\"verify_limit\": %llu, \"verify_checks\": %llu, \"verify_mismatches\": %llu}",
        s.installed ? "true" : "false",
        s.bfs_on ? "true" : "false",
        s.building_on ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        static_cast<unsigned long long>(s.bfs_fast_calls),
        static_cast<unsigned long long>(s.bfs_fallback_calls),
        static_cast<unsigned long long>(s.bfs_systems_emitted),
        static_cast<unsigned long long>(s.bfs_clique_bp_skips),
        static_cast<unsigned long long>(s.bfs_max_hops_early_breaks),
        static_cast<unsigned long long>(s.can_build_tooltip_passthrough),
        static_cast<unsigned long long>(s.can_build_fast_reject_flags),
        static_cast<unsigned long long>(s.can_build_fast_reject_owner),
        static_cast<unsigned long long>(s.can_build_fast_reject_colonize),
        static_cast<unsigned long long>(s.can_build_fast_reject_no_slots),
        static_cast<unsigned long long>(s.can_build_fast_reject_cap),
        static_cast<unsigned long long>(s.can_build_forward_orig),
        static_cast<unsigned long long>(s.colony_eval_calls),
        static_cast<unsigned long long>(s.colony_eval_empty_skips),
        static_cast<unsigned long long>(s.colony_eval_colonizing_skips),
        static_cast<unsigned long long>(s.colony_eval_full_slots_skips),
        static_cast<unsigned long long>(s.colony_eval_active_runs),
        static_cast<unsigned long long>(s.verify_limit),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts
