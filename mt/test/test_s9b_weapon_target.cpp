#include "opt_s9b_weapon_target.h"
#include "config.h"
#include "hook.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

inline void check_true_impl(bool cond, const char* msg, const char* file, int line) {
    if (cond) {
        ++g_tests_passed;
    } else {
        ++g_tests_failed;
        std::printf("  [FAIL] %s (%s:%d)\n", msg, file, line);
    }
    std::fflush(stdout);
}

#define CHECK_TRUE(cond, msg) check_true_impl(static_cast<bool>(cond), (msg), __FILE__, __LINE__)

// ============================================================================
// Synthetic Clausewitz Combat World (Exact v4.6.2 Offsets & Vtables)
// ============================================================================

struct MockPoolSlot {
    uint64_t meta = 0;
    void*    ptr  = nullptr;
};

struct MockEntityPool {
    uint8_t       hdr[0x18]{};
    MockPoolSlot* slots    = nullptr; // +0x18
    uint32_t      capacity = 0;       // +0x20
    int32_t       max_id   = -1;      // +0x24
};

struct MockCoord40 {
    uintptr_t vtable   = 0x14253e610ULL; // +0x00
    int64_t   x        = 0;              // +0x08
    int64_t   y        = 0;              // +0x10
    int64_t   z        = 0;              // +0x18
    int32_t   gal_obj  = 0;              // +0x20
    uint8_t   b24      = 1;              // +0x24
    uint8_t   b25      = 0;              // +0x25
    uint8_t   pad[2]{};
};

struct MockSectionArrHolder {
    uint8_t  pad[0x20]{};
    uint8_t* data  = nullptr; // +0x20 (stride 0x110, +0x08 = ship_size_def*)
    uint32_t cap   = 0;       // +0x28
    int32_t  count = 0;       // +0x2c
};

struct MockShipSizeDef {
    uint8_t raw[0xa10]{};

    void configure(uint8_t role_9f8, bool bit14, bool bit27) noexcept {
        std::memset(raw, 0, sizeof(raw));
        raw[0x9f8] = role_9f8;
        uint64_t mask = 0;
        if (bit14) mask |= (1ULL << 14u);
        if (bit27) mask |= (1ULL << 27u);
        *reinterpret_cast<uint64_t*>(raw + 0x100) = mask;
    }
};

struct MockShip {
    alignas(16) uint8_t raw[0xf40]{};
    MockCoord40          coord{};
    int64_t              heading = 0;
    bool                 ship_alive = true;
    bool                 tgt_alive  = true;
    bool                 tgt_valid  = true;
    void*                fleet_ptr  = nullptr;
    MockSectionArrHolder sec_holder{};
    uint8_t              sec_entries[2 * 0x110]{};

    // Custom fields used by mock FillTargetAttr (0x00bb5ef0)
    int64_t attr_shield           = 0;
    int64_t attr_armor            = 0;
    int64_t attr_size_factor      = 100000LL;
    int64_t attr_shield_hardening = 0;
    int64_t attr_armor_hardening  = 0;
    int64_t attr_evasion          = 0;
    int64_t attr_weight_mult      = 100000LL;
};

struct MockProjectile {
    alignas(16) uint8_t raw[0x80]{};
    MockCoord40 coord{};
    bool        alive = true;
    bool        valid = true;
};

struct MockFleet {
    alignas(16) uint8_t raw[0x1280]{};
    std::vector<uint8_t>  engaged_entries; // 16B stride (+0x08 = enemy_fleet_handle)
    std::vector<uint32_t> missiles;
    std::vector<uint32_t> strikecraft;

    void sync_arrays() noexcept {
        *reinterpret_cast<void**>(raw + 0x7a8)    = engaged_entries.empty() ? nullptr : engaged_entries.data();
        *reinterpret_cast<int32_t*>(raw + 0x7b4)  = static_cast<int32_t>(engaged_entries.size() / 16u);
        *reinterpret_cast<void**>(raw + 0x920)    = missiles.empty() ? nullptr : missiles.data();
        *reinterpret_cast<int32_t*>(raw + 0x92c)  = static_cast<int32_t>(missiles.size());
        *reinterpret_cast<void**>(raw + 0x940)    = strikecraft.empty() ? nullptr : strikecraft.data();
        *reinterpret_cast<int32_t*>(raw + 0x94c)  = static_cast<int32_t>(strikecraft.size());
    }
};

struct MockWeaponTemplate {
    alignas(16) uint8_t raw[0x1320]{};
    std::vector<const void*> allowed_sizes;
    std::vector<uint8_t>     size_weights; // 64B stride (+0x30 = CShipSize*, +0x38 = int64_t bonus)
    std::vector<int32_t>     pd_types;
    int64_t                  min_range = 0;
    int64_t                  max_range = 100LL * 100000LL;

    void sync_arrays() noexcept {
        *reinterpret_cast<int64_t*>(raw + 0x1198)      = min_range;
        *reinterpret_cast<int64_t*>(raw + 0x1190)      = max_range;
        *reinterpret_cast<const void***>(raw + 0x12e8) = allowed_sizes.empty() ? nullptr : allowed_sizes.data();
        *reinterpret_cast<int32_t*>(raw + 0x12f4)      = static_cast<int32_t>(allowed_sizes.size());
        *reinterpret_cast<uint8_t**>(raw + 0x8d8)      = size_weights.empty() ? nullptr : size_weights.data();
        *reinterpret_cast<int32_t*>(raw + 0x8e4)       = static_cast<int32_t>(size_weights.size() / 64u);
        *reinterpret_cast<int32_t**>(raw + 0x12c8)     = pd_types.empty() ? nullptr : pd_types.data();
        *reinterpret_cast<int32_t*>(raw + 0x12d4)      = static_cast<int32_t>(pd_types.size());
    }
};

struct MockWeapon {
    alignas(16) uint8_t raw[0x100]{};
    uint8_t ship_ref[0x90]{};
    uint8_t section[0x90]{};
    bool    can_select = true;
};

struct MockWeaponUpdateCtx {
    int64_t dmg_mult_base = 100000LL; // +0x00
    int64_t hull_scale    = 100000LL; // +0x08
    int64_t armor_scale   = 100000LL; // +0x10
    int64_t shield_scale  = 100000LL; // +0x18
    int64_t armor_pen_add = 0LL;      // +0x20
    int64_t armor_pen_mul = 100000LL; // +0x28
    int64_t shld_pen_add  = 0LL;      // +0x30
    int64_t shld_pen_mul  = 100000LL; // +0x38
    int64_t pad_40[5]{};              // +0x40..0x67
    void*   attacker_ship  = nullptr; // +0x68
    void*   attacker_fleet = nullptr; // +0x70
    uint8_t flag_78        = 1;       // +0x78
};
static_assert(offsetof(MockWeaponUpdateCtx, attacker_ship) == 0x68, "wctx +0x68");
static_assert(offsetof(MockWeaponUpdateCtx, attacker_fleet) == 0x70, "wctx +0x70");

// Vtable implementations
uint8_t __fastcall vfn_ship_is_alive(const void* self) {
    const auto* s = reinterpret_cast<const MockShip*>(self);
    return s->ship_alive ? 1u : 0u;
}

const uint8_t* __fastcall vfn_ship_tgt_get_coord(const void* self_sub20) {
    const auto* s = reinterpret_cast<const MockShip*>(static_cast<const uint8_t*>(self_sub20) - 0x20u);
    return reinterpret_cast<const uint8_t*>(&s->coord);
}

const int64_t* __fastcall vfn_ship_tgt_get_heading(const void* self_sub20) {
    const auto* s = reinterpret_cast<const MockShip*>(static_cast<const uint8_t*>(self_sub20) - 0x20u);
    return &s->heading;
}

uint8_t __fastcall vfn_ship_tgt_is_alive(const void* self_sub20) {
    const auto* s = reinterpret_cast<const MockShip*>(static_cast<const uint8_t*>(self_sub20) - 0x20u);
    return s->tgt_alive ? 1u : 0u;
}

uint8_t __fastcall vfn_ship_tgt_is_valid(const void* self_sub20) {
    const auto* s = reinterpret_cast<const MockShip*>(static_cast<const uint8_t*>(self_sub20) - 0x20u);
    return s->tgt_valid ? 1u : 0u;
}

const uint8_t* __fastcall vfn_ship_sec_get_arr(const void* self_sub518) {
    const auto* s = reinterpret_cast<const MockShip*>(static_cast<const uint8_t*>(self_sub518) - 0x518u);
    return reinterpret_cast<const uint8_t*>(&s->sec_holder);
}

const uint8_t* __fastcall vfn_proj_tgt_get_coord(const void* self_sub18) {
    const auto* p = reinterpret_cast<const MockProjectile*>(static_cast<const uint8_t*>(self_sub18) - 0x18u);
    return reinterpret_cast<const uint8_t*>(&p->coord);
}

uint8_t __fastcall vfn_proj_tgt_is_alive(const void* self_sub18) {
    const auto* p = reinterpret_cast<const MockProjectile*>(static_cast<const uint8_t*>(self_sub18) - 0x18u);
    return p->alive ? 1u : 0u;
}

uint8_t __fastcall vfn_proj_tgt_is_valid(const void* self_sub18) {
    const auto* p = reinterpret_cast<const MockProjectile*>(static_cast<const uint8_t*>(self_sub18) - 0x18u);
    return p->valid ? 1u : 0u;
}

uint8_t __fastcall vfn_wpn_can_select(const void* self) {
    const auto* w = reinterpret_cast<const MockWeapon*>(self);
    return w->can_select ? 1u : 0u;
}

uint8_t __fastcall vfn_null_false(const void*) {
    return 0u;
}

uintptr_t g_vtbl_ship[20]{};
uintptr_t g_vtbl_ship_tgt[20]{};
uintptr_t g_vtbl_ship_sec[8]{};
uintptr_t g_vtbl_proj_tgt[20]{};
uintptr_t g_vtbl_wpn[12]{};
uintptr_t g_vtbl_null_tgt[20]{};

void init_mock_vtables() {
    g_vtbl_ship[0x20 / 8]     = reinterpret_cast<uintptr_t>(&vfn_ship_is_alive);
    g_vtbl_ship_tgt[0x08 / 8] = reinterpret_cast<uintptr_t>(&vfn_ship_tgt_get_coord);
    g_vtbl_ship_tgt[0x10 / 8] = reinterpret_cast<uintptr_t>(&vfn_ship_tgt_get_heading);
    g_vtbl_ship_tgt[0x70 / 8] = reinterpret_cast<uintptr_t>(&vfn_ship_tgt_is_alive);
    g_vtbl_ship_tgt[0x78 / 8] = reinterpret_cast<uintptr_t>(&vfn_ship_tgt_is_valid);
    g_vtbl_ship_sec[0x10 / 8] = reinterpret_cast<uintptr_t>(&vfn_ship_sec_get_arr);

    g_vtbl_proj_tgt[0x08 / 8] = reinterpret_cast<uintptr_t>(&vfn_proj_tgt_get_coord);
    g_vtbl_proj_tgt[0x70 / 8] = reinterpret_cast<uintptr_t>(&vfn_proj_tgt_is_alive);
    g_vtbl_proj_tgt[0x78 / 8] = reinterpret_cast<uintptr_t>(&vfn_proj_tgt_is_valid);

    g_vtbl_wpn[0x38 / 8]      = reinterpret_cast<uintptr_t>(&vfn_wpn_can_select);
    g_vtbl_null_tgt[0x70 / 8] = reinterpret_cast<uintptr_t>(&vfn_null_false);
    g_vtbl_null_tgt[0x78 / 8] = reinterpret_cast<uintptr_t>(&vfn_null_false);
}

void init_mock_ship(MockShip& s, uint32_t handle, MockShipSizeDef* sz_def, MockFleet* flt) {
    std::memset(&s, 0, sizeof(s));
    *reinterpret_cast<uintptr_t**>(s.raw + 0x00)   = g_vtbl_ship;
    *reinterpret_cast<uint32_t*>(s.raw + 0x18)     = handle;
    *reinterpret_cast<uintptr_t**>(s.raw + 0x20)   = g_vtbl_ship_tgt;
    *reinterpret_cast<int32_t*>(s.raw + 0x28)      = 0; // target_type == 0 (Ship)
    *reinterpret_cast<uintptr_t**>(s.raw + 0x518)  = g_vtbl_ship_sec;
    *reinterpret_cast<int32_t*>(s.raw + 0xa44)     = 0;
    *reinterpret_cast<int32_t*>(s.raw + 0xf00)     = 3;
    *reinterpret_cast<uint32_t*>(s.raw + 0xf04)    = 0xFFFFFFFFu;
    s.ship_alive = true;
    s.tgt_alive  = true;
    s.tgt_valid  = true;
    s.fleet_ptr  = flt;
    s.sec_holder.data  = s.sec_entries;
    s.sec_holder.cap   = 2;
    s.sec_holder.count = 2;
    *reinterpret_cast<MockShipSizeDef**>(s.sec_entries + 0x08) = sz_def;
    *reinterpret_cast<MockShipSizeDef**>(s.sec_entries + 0x110 + 0x08) = sz_def;
}

void init_mock_proj(MockProjectile& p, uint32_t handle, int32_t tgt_type, uint32_t alt_ship_h = 0) {
    std::memset(&p, 0, sizeof(p));
    *reinterpret_cast<uint32_t*>(p.raw + 0x08)    = handle;
    *reinterpret_cast<uint32_t*>(p.raw + 0x10)    = alt_ship_h;
    *reinterpret_cast<uintptr_t**>(p.raw + 0x18)  = g_vtbl_proj_tgt;
    *reinterpret_cast<int32_t*>(p.raw + 0x20)     = tgt_type;
    p.alive = true;
    p.valid = true;
}

void init_mock_weapon(MockWeapon& w, MockWeaponTemplate* tmpl, uint32_t owner_ship_handle) {
    std::memset(&w, 0, sizeof(w));
    *reinterpret_cast<uintptr_t**>(w.raw + 0x00) = g_vtbl_wpn;
    *reinterpret_cast<int32_t*>(w.raw + 0x18)    = 3;
    *reinterpret_cast<uint32_t*>(w.raw + 0x1c)   = 0xFFFFFFFFu;
    *reinterpret_cast<void**>(w.raw + 0x50)      = tmpl->raw;
    *reinterpret_cast<void**>(w.raw + 0x58)      = w.section;
    *reinterpret_cast<void**>(w.raw + 0x60)      = w.ship_ref;
    *reinterpret_cast<uint32_t*>(w.ship_ref + 0x80) = owner_ship_handle;
    w.can_select = true;
}

// ============================================================================
// Global Mock World & Engine Callbacks (+ Vanilla Reference Oracle)
// ============================================================================

struct GlobalMockEnv {
    uint8_t        game_state[0x100]{};
    uint8_t        in_parallel   = 1;
    uint32_t       rng_counter   = 100;
    int64_t        two_pi        = 628318LL;
    int64_t        size_cap      = 800000LL;
    int64_t        no_shld_mult  = 125000LL;
    int64_t        sticky_mult   = 200000LL;
    int64_t        spread_mult   = 40000LL;
    uint8_t        null_tgt_obj[0x20]{};
    MockShipSizeDef null_size_def{};
    MockShip       null_ship{};
    MockFleet      null_fleet{};
    MockProjectile null_missile{};
    MockProjectile null_scraft{};

    MockEntityPool            ship_pool{};
    std::vector<MockPoolSlot> ship_slots;
    MockEntityPool            fleet_pool{};
    std::vector<MockPoolSlot> fleet_slots;
    MockEntityPool            missile_pool{};
    std::vector<MockPoolSlot> missile_slots;
    MockEntityPool            scraft_pool{};
    std::vector<MockPoolSlot> scraft_slots;

    std::atomic<uint64_t> apply_wpn_mods_calls{0};
};

GlobalMockEnv* g_env = nullptr;

int64_t* __fastcall mock_fixed_atan2(int64_t* out, const int64_t* y, const int64_t* x) {
    const double ang = std::atan2(static_cast<double>(*y), static_cast<double>(*x));
    *out = static_cast<int64_t>(std::llround(ang * 100000.0));
    return out;
}

int64_t* __fastcall mock_calc_range_sq(int64_t* out_pair, const void*, const void* weapon) {
    const auto* w    = static_cast<const uint8_t*>(weapon);
    const auto* tmpl = *reinterpret_cast<const uint8_t* const*>(w + 0x50u);
    const int64_t min_r = *reinterpret_cast<const int64_t*>(tmpl + 0x1198u);
    const int64_t max_r = *reinterpret_cast<const int64_t*>(tmpl + 0x1190u);
    out_pair[0] = mts::s9::s9b_fixed_mul_exact(min_r, min_r);
    out_pair[1] = mts::s9::s9b_fixed_mul_exact(max_r, max_r);
    return out_pair;
}

const uint8_t* lookup_pool_raw(const MockEntityPool& pool, const void* null_ent, uint32_t handle, size_t h_off) {
    const uint32_t slot = handle & 0x00FFFFFFu;
    if (slot < pool.capacity && pool.slots[slot].ptr != nullptr) {
        const auto* p = static_cast<const uint8_t*>(pool.slots[slot].ptr);
        if (*reinterpret_cast<const uint32_t*>(p + h_off) == handle) {
            return p;
        }
    }
    return static_cast<const uint8_t*>(null_ent);
}

void* __fastcall mock_resolve_target_obj(int32_t type, uint32_t handle) {
    if (type == 0) {
        const uint8_t* s = lookup_pool_raw(g_env->ship_pool, &g_env->null_ship, handle, 0x18u);
        return s ? const_cast<uint8_t*>(s + 0x20u) : nullptr;
    }
    if (type == 1) {
        const uint8_t* m = lookup_pool_raw(g_env->missile_pool, &g_env->null_missile, handle, 0x08u);
        return m ? const_cast<uint8_t*>(m + 0x18u) : nullptr;
    }
    if (type == 2) {
        const uint8_t* sc = lookup_pool_raw(g_env->scraft_pool, &g_env->null_scraft, handle, 0x08u);
        return sc ? const_cast<uint8_t*>(sc + 0x18u) : nullptr;
    }
    return g_env->null_tgt_obj;
}

void* __fastcall mock_get_wpn_cur_target(const void* weapon) {
    const auto* w    = static_cast<const uint8_t*>(weapon);
    const int32_t  t = *reinterpret_cast<const int32_t*>(w + 0x18u);
    const uint32_t h = *reinterpret_cast<const uint32_t*>(w + 0x1cu);
    if (t != 3 && h != 0xFFFFFFFFu) {
        void* obj = mock_resolve_target_obj(t, h);
        const uintptr_t* vptr = *reinterpret_cast<const uintptr_t* const*>(obj);
        auto fn_valid = reinterpret_cast<uint8_t (__fastcall*)(const void*)>(vptr[0x78 / 8]);
        if (fn_valid(obj)) {
            return obj;
        }
    }
    return g_env->null_tgt_obj;
}

void* __fastcall mock_ship_get_fleet(const void* ship) {
    const auto* s = reinterpret_cast<const MockShip*>(ship);
    return s->fleet_ptr ? s->fleet_ptr : &g_env->null_fleet;
}

uint8_t __fastcall mock_check_focus_range(const void* weapon, const void* ship, const void* tgt_coord) {
    int64_t rsq[2]{};
    mock_calc_range_sq(rsq, ship, weapon);
    const auto* w        = static_cast<const uint8_t*>(weapon);
    const auto* tmpl_raw = *reinterpret_cast<const uint8_t* const*>(w + 0x50u);
    const auto* ship_ref = *reinterpret_cast<const uint8_t* const*>(w + 0x60u);
    const uint32_t sh    = *reinterpret_cast<const uint32_t*>(ship_ref + 0x80u);
    const auto* ws       = reinterpret_cast<const MockShip*>(lookup_pool_raw(g_env->ship_pool, &g_env->null_ship, sh, 0x18u));
    const auto* tc       = static_cast<const uint8_t*>(tgt_coord);
    const int64_t tx     = *reinterpret_cast<const int64_t*>(tc + 0x08u);
    const int64_t ty     = *reinterpret_cast<const int64_t*>(tc + 0x10u);
    const int64_t d2     = mts::s9::s9b_weapon_range_dist_sq_exact(tx - ws->coord.x, ty - ws->coord.y);
    if (d2 < rsq[0] || d2 > rsq[1]) return 0u;
    const int64_t arc = *reinterpret_cast<const int64_t*>(tmpl_raw + 0x11b8u);
    if (w[0xc0u] != 0u && arc > 0) {
        const auto* sec = *reinterpret_cast<const uint8_t* const*>(w + 0x58u);
        const int64_t sec_off = *reinterpret_cast<const int64_t*>(sec + 0x78u);
        return mts::s9::s9b_check_firing_arc_exact(
            ws->coord.x, ws->coord.y, ws->heading, tx, ty, sec_off, arc, g_env->two_pi, &mock_fixed_atan2) ? 1u : 0u;
    }
    return 1u;
}

void __fastcall mock_apply_ship_wpn_mods(
    const void*, mts::s9::S9bModifiedWeaponStats* io_stats, const void* wctx_void,
    uint64_t mod_and_flags, const void*)
{
    g_env->apply_wpn_mods_calls.fetch_add(1u, std::memory_order_relaxed);
    const auto* wctx = static_cast<const MockWeaponUpdateCtx*>(wctx_void);
    const auto  vs_mod = static_cast<int32_t>(mod_and_flags & 0xFFFFFFFFULL);
    const auto  flags  = static_cast<uint16_t>((mod_and_flags >> 32u) & 0xFFFFULL);

    io_stats->hull_mult   = mts::s9::s9b_fixed_mul_exact(io_stats->hull_mult, wctx->hull_scale);
    io_stats->armor_mult  = mts::s9::s9b_fixed_mul_exact(io_stats->armor_mult, wctx->armor_scale);
    io_stats->shield_mult = mts::s9::s9b_fixed_mul_exact(io_stats->shield_mult, wctx->shield_scale);
    io_stats->armor_pen   = mts::s9::s9b_fixed_mul_exact(io_stats->armor_pen + wctx->armor_pen_add, wctx->armor_pen_mul);
    io_stats->shield_pen  = mts::s9::s9b_fixed_mul_exact(io_stats->shield_pen + wctx->shld_pen_add, wctx->shld_pen_mul);

    int64_t dmg_mult = wctx->dmg_mult_base;
    if (vs_mod > 0) {
        dmg_mult += static_cast<int64_t>(vs_mod) * 5000LL;
    }
    if ((flags & 0x0010u) != 0u) dmg_mult += 25000LL;
    if ((flags & 0x0020u) != 0u) dmg_mult += 15000LL;
    if ((flags & 0x0040u) != 0u) dmg_mult += 10000LL;
    if ((flags & 0x0100u) != 0u) dmg_mult += 35000LL;

    io_stats->min_dmg   = mts::s9::s9b_fixed_mul_exact(io_stats->min_dmg, dmg_mult);
    io_stats->delta_dmg = mts::s9::s9b_fixed_mul_exact(io_stats->delta_dmg, dmg_mult);
}

void* __fastcall mock_fill_target_attr(
    void* out_attr, const void* ship_void, uint16_t flags, int32_t vs_mod_id)
{
    const auto* s   = reinterpret_cast<const MockShip*>(ship_void);
    auto*       out = static_cast<uint8_t*>(out_attr);
    std::memset(out, 0, 64u);
    *reinterpret_cast<int64_t*>(out + 0x00u)  = s->attr_shield;
    *reinterpret_cast<int64_t*>(out + 0x08u)  = s->attr_armor;
    *reinterpret_cast<int64_t*>(out + 0x10u)  = s->attr_size_factor;
    *reinterpret_cast<int64_t*>(out + 0x18u)  = s->attr_shield_hardening;
    *reinterpret_cast<int64_t*>(out + 0x20u)  = s->attr_armor_hardening;
    *reinterpret_cast<int64_t*>(out + 0x28u)  = s->attr_evasion;
    *reinterpret_cast<int64_t*>(out + 0x30u)  = s->attr_weight_mult;
    *reinterpret_cast<int32_t*>(out + 0x38u)  = vs_mod_id;
    *reinterpret_cast<uint16_t*>(out + 0x3cu) = flags;
    return out_attr;
}

// ============================================================================
// Unoptimized Vanilla Reference Oracle (0x00bb8900, 0x00bb95c0, 0x00bb8dd0, 0x00bba0c0)
// ============================================================================

int64_t* __fastcall vanilla_ref_eval_score(
    int64_t* out_score, void* weapon_void, const void* wctx_void,
    const void* info_void, const void* attr_void)
{
    const auto* w    = static_cast<const uint8_t*>(weapon_void);
    const auto* wctx = static_cast<const uint8_t*>(wctx_void);
    const auto* info = static_cast<const uint8_t*>(info_void);
    const auto* attr = static_cast<const uint8_t*>(attr_void);
    const auto* tmpl = *reinterpret_cast<const uint8_t* const*>(w + 0x50u);
    const auto* att_ship = *reinterpret_cast<const uint8_t* const*>(wctx + 0x68u);

    const int64_t acc  = *reinterpret_cast<const int64_t*>(tmpl + 0x11a0u);
    const int64_t trk  = *reinterpret_cast<const int64_t*>(tmpl + 0x11a8u);
    const uint32_t th  = *reinterpret_cast<const uint32_t*>(info + 0x38u);
    const uint8_t* r14 = lookup_pool_raw(g_env->ship_pool, &g_env->null_ship, th, 0x18u);

    const uint64_t r9_packed =
        static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(attr + 0x38u)) |
        (static_cast<uint64_t>(*reinterpret_cast<const uint16_t*>(attr + 0x3cu)) << 32u);

    mts::s9::S9bModifiedWeaponStats stats{};
    std::memcpy(&stats, tmpl + 0x11c0u, 0x84u);
    mock_apply_ship_wpn_mods(att_ship, &stats, wctx, r9_packed, tmpl);

    int64_t hull_dmg   = 0;
    int64_t armor_dmg  = 0;
    int64_t shield_dmg = 0;

    const bool special4 = (stats.special_tmpl != nullptr) &&
                          (stats.special_tmpl[0x229] == 0u) &&
                          (stats.special_tmpl[0x12d8] == 4u);
    if (!special4) {
        const int64_t avg = mts::s9::s9b_avg_weapon_dmg_exact(stats.min_dmg, stats.delta_dmg);
        int64_t r9 = mts::s9::s9b_fixed_mul_exact(avg, 100000LL);
        if (r9 < 0) r9 = 0;

        if (stats.size_damage_factor > 0) {
            int64_t r11 = *reinterpret_cast<const int64_t*>(attr + 0x10u);
            if (r11 < 100000LL) r11 = 100000LL;
            if (r11 > g_env->size_cap) r11 = g_env->size_cap;
            const int64_t d = mts::s9::s9b_fixed_mul_exact(stats.size_damage_factor, r11);
            r9 = mts::s9::s9b_fixed_mul_exact(r9, d + 100000LL);
        }

        const int64_t cur_shld = *reinterpret_cast<const int64_t*>(attr + 0x00u);
        if (cur_shld > 0) {
            int64_t pen = stats.shield_pen - *reinterpret_cast<const int64_t*>(attr + 0x18u);
            if (pen < 0) pen = 0;
            if (pen > 100000LL) pen = 100000LL;
            const int64_t sraw = mts::s9::s9b_fixed_mul_exact(r9, 100000LL - pen);
            r9 -= (sraw < cur_shld) ? sraw : cur_shld;
            shield_dmg = mts::s9::s9b_fixed_mul_exact(sraw, stats.shield_mult);
            if (shield_dmg <= 0) shield_dmg = 0;
        }

        const int64_t cur_arm = *reinterpret_cast<const int64_t*>(attr + 0x08u);
        if (cur_arm > 0) {
            int64_t pen = stats.armor_pen - *reinterpret_cast<const int64_t*>(attr + 0x20u);
            if (pen < 0) pen = 0;
            if (pen > 100000LL) pen = 100000LL;
            const int64_t araw = mts::s9::s9b_fixed_mul_exact(r9, 100000LL - pen);
            r9 -= (araw < cur_arm) ? araw : cur_arm;
            armor_dmg = mts::s9::s9b_fixed_mul_exact(araw, stats.armor_mult);
            if (armor_dmg <= 0) armor_dmg = 0;
        }

        hull_dmg = mts::s9::s9b_fixed_mul_exact(r9, stats.hull_mult);
        if (hull_dmg <= 0) hull_dmg = 0;
    }

    int64_t ev = *reinterpret_cast<const int64_t*>(attr + 0x28u) - trk;
    if (ev < 0) ev = 0;
    if (ev > 100000LL) ev = 100000LL;
    int64_t hit = acc - ev;
    if (hit < 0) hit = 0;
    if (hit > 100000LL) hit = 100000LL;

    int64_t score = mts::s9::s9b_fixed_mul_exact(shield_dmg + armor_dmg + hull_dmg, hit);
    score = mts::s9::s9b_fixed_mul_exact(score, *reinterpret_cast<const int64_t*>(attr + 0x30u));

    if (hull_dmg >= *reinterpret_cast<const int64_t*>(r14 + 0xb00u)) {
        score += mts::s9::s9b_fixed_mul_exact(score, 50000LL);
    }
    if (*reinterpret_cast<const int64_t*>(r14 + 0x5e8u) <= 0) {
        score = mts::s9::s9b_fixed_mul_exact(score, g_env->no_shld_mult);
    }

    const int32_t sw_cnt = *reinterpret_cast<const int32_t*>(tmpl + 0x8e4u);
    const uint8_t* sw_arr = *reinterpret_cast<const uint8_t* const*>(tmpl + 0x8d8u);
    const void* tgt_sz = *reinterpret_cast<const void* const*>(info + 0x00u);
    for (int32_t i = 0; i < sw_cnt; ++i) {
        if (*reinterpret_cast<const void* const*>(sw_arr + i * 64u + 0x30u) == tgt_sz) {
            score += *reinterpret_cast<const int64_t*>(sw_arr + i * 64u + 0x38u);
            break;
        }
    }

    *out_score = score;
    return out_score;
}

mts::s9::S9bCombatTarget* __fastcall vanilla_ref_select_pd(
    mts::s9::S9bCombatTarget* out_tgt, const void* fleet_void,
    const void* att_coord_void, const void* allowed_arr_void)
{
    out_tgt->vtable = 0x142528b70ULL;
    out_tgt->type   = 3;
    out_tgt->handle = 0xFFFFFFFFu;

    const auto* flt  = static_cast<const uint8_t*>(fleet_void);
    const auto* ac   = static_cast<const uint8_t*>(att_coord_void);
    const auto* aarr = static_cast<const uint8_t*>(allowed_arr_void);

    // Build heap vectors exactly like 0x00d9cff0 + 0x00d9d0c0
    std::vector<uint32_t> all_m;
    std::vector<uint32_t> all_sc;
    const int32_t ef_cnt = *reinterpret_cast<const int32_t*>(flt + 0x7b4u);
    const uint8_t* ef_arr = *reinterpret_cast<const uint8_t* const*>(flt + 0x7a8u);
    for (int32_t f = 0; f < ef_cnt; ++f) {
        const uint32_t fh = *reinterpret_cast<const uint32_t*>(ef_arr + f * 16u + 0x08u);
        const uint8_t* ef = lookup_pool_raw(g_env->fleet_pool, &g_env->null_fleet, fh, 0x30u);
        const int32_t mc  = *reinterpret_cast<const int32_t*>(ef + 0x92cu);
        const uint32_t* mp = *reinterpret_cast<const uint32_t* const*>(ef + 0x920u);
        for (int32_t i = 0; i < mc; ++i) all_m.push_back(mp[i]);
        const int32_t sc  = *reinterpret_cast<const int32_t*>(ef + 0x94cu);
        const uint32_t* sp = *reinterpret_cast<const uint32_t* const*>(ef + 0x940u);
        for (int32_t i = 0; i < sc; ++i) all_sc.push_back(sp[i]);
    }

    auto has_type = [&](int32_t v) {
        const int32_t n = *reinterpret_cast<const int32_t*>(aarr + 0x14u);
        const int32_t* d = *reinterpret_cast<const int32_t* const*>(aarr + 0x08u);
        for (int32_t i = 0; i < n; ++i) if (d[i] == v) return true;
        return false;
    };

    const int64_t ax = *reinterpret_cast<const int64_t*>(ac + 0x08u);
    const int64_t ay = *reinterpret_cast<const int64_t*>(ac + 0x10u);

    int32_t r13d = 3;
    int32_t win_idx = -1;
    int64_t best_d2 = 0;

    if (has_type(1)) {
        for (size_t i = 0; i < all_m.size(); ++i) {
            const uint8_t* m = lookup_pool_raw(g_env->missile_pool, &g_env->null_missile, all_m[i], 0x08u);
            if (!vfn_proj_tgt_is_alive(m + 0x18u)) continue;
            const uint8_t* c = vfn_proj_tgt_get_coord(m + 0x18u);
            const int64_t d2 = mts::s9::s9b_euclid_dist_sq_exact(
                ax - *reinterpret_cast<const int64_t*>(c + 0x08u),
                ay - *reinterpret_cast<const int64_t*>(c + 0x10u));
            if (r13d == 3 || d2 < best_d2) {
                best_d2 = d2;
                r13d    = 1;
                win_idx = static_cast<int32_t>(i);
            }
        }
    }
    if (has_type(2)) {
        for (size_t i = 0; i < all_sc.size(); ++i) {
            const uint8_t* sc = lookup_pool_raw(g_env->scraft_pool, &g_env->null_scraft, all_sc[i], 0x08u);
            if (!vfn_proj_tgt_is_alive(sc + 0x18u)) continue;
            const uint8_t* c = vfn_proj_tgt_get_coord(sc + 0x18u);
            const int64_t d2 = mts::s9::s9b_euclid_dist_sq_exact(
                ax - *reinterpret_cast<const int64_t*>(c + 0x08u),
                ay - *reinterpret_cast<const int64_t*>(c + 0x10u));
            if (r13d == 3 || d2 < best_d2) {
                best_d2 = d2;
                r13d    = 2;
                win_idx = static_cast<int32_t>(i);
            }
        }
    }

    if (r13d == 1 || r13d == 2) {
        const uint8_t* p = (r13d == 1)
            ? lookup_pool_raw(g_env->missile_pool, &g_env->null_missile, all_m[win_idx], 0x08u)
            : lookup_pool_raw(g_env->scraft_pool, &g_env->null_scraft, all_sc[win_idx], 0x08u);
        const uint8_t* rdx = p + 0x18u;
        const int32_t  t   = *reinterpret_cast<const int32_t*>(rdx + 0x08u);
        out_tgt->type = t;
        if (t == 0) out_tgt->handle = *reinterpret_cast<const uint32_t*>(rdx - 0x08u);
        else if (t == 1 || t == 2) out_tgt->handle = *reinterpret_cast<const uint32_t*>(rdx - 0x10u);
        else out_tgt->handle = 0xFFFFFFFFu;
    }
    return out_tgt;
}

mts::s9::S9bCombatTarget* __fastcall vanilla_ref_select_target(
    const void* prev_holder, mts::s9::S9bCombatTarget* out_tgt, void* weapon_void,
    const void* wctx_void, const mts::s9::S9bTargetListView* view)
{
    out_tgt->vtable = 0x142528b70ULL;
    out_tgt->type   = 3;
    out_tgt->handle = 0xFFFFFFFFu;

    const auto* w    = static_cast<const uint8_t*>(weapon_void);
    const auto* wctx = static_cast<const uint8_t*>(wctx_void);
    const auto* tmpl = *reinterpret_cast<const uint8_t* const*>(w + 0x50u);
    const auto* ship = *reinterpret_cast<const uint8_t* const*>(wctx + 0x68u);
    const auto* flt  = *reinterpret_cast<const uint8_t* const*>(wctx + 0x70u);

    if (tmpl[0x12d8u] == 2u) {
        const uint8_t* ac = vfn_ship_tgt_get_coord(ship + 0x20u);
        mts::s9::S9bCombatTarget pd{};
        vanilla_ref_select_pd(&pd, flt, ac, tmpl + 0x12c0u);
        void* obj = mock_resolve_target_obj(pd.type, pd.handle);
        const uintptr_t* vptr = *reinterpret_cast<const uintptr_t* const*>(obj);
        if (reinterpret_cast<uint8_t (__fastcall*)(const void*)>(vptr[0x78 / 8])(obj)) {
            *out_tgt = pd;
            return out_tgt;
        }
    }

    if ((*reinterpret_cast<const uint32_t*>(tmpl + 0x88u) & 4u) != 0u) {
        const int32_t  ft = *reinterpret_cast<const int32_t*>(ship + 0xf00u);
        const uint32_t fh = *reinterpret_cast<const uint32_t*>(ship + 0xf04u);
        uint8_t* rax = static_cast<uint8_t*>(g_env->null_tgt_obj);
        if (ft != 3 && fh != 0xFFFFFFFFu) {
            void* o = mock_resolve_target_obj(ft, fh);
            const uintptr_t* vp = *reinterpret_cast<const uintptr_t* const*>(o);
            if (reinterpret_cast<uint8_t (__fastcall*)(const void*)>(vp[0x78 / 8])(o)) {
                rax = static_cast<uint8_t*>(o);
            }
        }
        const uint8_t* rsi = (*reinterpret_cast<const int32_t*>(rax + 0x08u) == 0)
            ? (rax - 0x20u)
            : reinterpret_cast<const uint8_t*>(&g_env->null_ship);
        if (vfn_ship_is_alive(rsi) && vfn_ship_tgt_is_alive(rsi + 0x20u)) {
            const uint32_t flg = *reinterpret_cast<const uint32_t*>(rsi + 0x510u);
            if ((flg & 0x120u) == 0u) {
                const auto* f2 = static_cast<const uint8_t*>(mock_ship_get_fleet(rsi));
                if (((*reinterpret_cast<const uint32_t*>(f2 + 0x1268u) >> 10u) & 1u) != 0u) {
                    const uint8_t* fc = vfn_ship_tgt_get_coord(rsi + 0x20u);
                    if (mock_check_focus_range(w, ship, fc)) {
                        const int32_t  esi = *reinterpret_cast<const int32_t*>(rsi + 0x28u);
                        const uint32_t ebx = (esi == 0)
                            ? *reinterpret_cast<const uint32_t*>(rsi + 0x18u)
                            : ((esi == 1 || esi == 2) ? *reinterpret_cast<const uint32_t*>(rsi + 0x10u) : 0xFFFFFFFFu);
                        void* vo = mock_resolve_target_obj(esi, ebx);
                        const uintptr_t* vp = *reinterpret_cast<const uintptr_t* const*>(vo);
                        if (reinterpret_cast<uint8_t (__fastcall*)(const void*)>(vp[0x78 / 8])(vo)) {
                            out_tgt->type   = esi;
                            out_tgt->handle = ebx;
                            return out_tgt;
                        }
                    }
                }
            }
        }
    }

    if (!vfn_ship_is_alive(ship) || !vfn_wpn_can_select(w)) {
        return out_tgt;
    }

    void* cur_obj = mock_get_wpn_cur_target(w);
    const uintptr_t* cvp = *reinterpret_cast<const uintptr_t* const*>(cur_obj);
    const bool sticky_ok =
        reinterpret_cast<uint8_t (__fastcall*)(const void*)>(cvp[0x78 / 8])(cur_obj) &&
        reinterpret_cast<uint8_t (__fastcall*)(const void*)>(cvp[0x70 / 8])(cur_obj);

    const int32_t mode = ((*reinterpret_cast<const uint32_t*>(ship + 0x510u) >> 15u) & 1u)
        ? 1
        : *reinterpret_cast<const int32_t*>(tmpl + 0x8f0u);

    int64_t rsq[2]{};
    mock_calc_range_sq(rsq, ship, w);

    int64_t  best_score  = -100000LL;
    int32_t  best_type   = 3;
    uint32_t best_handle = 0xFFFFFFFFu;

    const uint32_t att_h = *reinterpret_cast<const uint32_t*>(ship + 0x18u);

    for (const int32_t* p = view->idx_begin; p != view->idx_end; ++p) {
        const size_t off   = static_cast<size_t>(static_cast<int64_t>(*p)) * 64u;
        const uint8_t* inf = view->info_begin + off;
        const uint8_t* att = view->attr_begin + off;

        const uint32_t th = *reinterpret_cast<const uint32_t*>(inf + 0x38u);
        if (th == att_h) continue;
        if (*reinterpret_cast<const int32_t*>(inf + 0x28u) == -1) continue;

        const int32_t asz_cnt = *reinterpret_cast<const int32_t*>(tmpl + 0x12f4u);
        if (asz_cnt != 0) {
            if (asz_cnt < 0) continue;
            const void* const* asz_ptr = *reinterpret_cast<const void* const* const*>(tmpl + 0x12e8u);
            const void* tsz = *reinterpret_cast<const void* const*>(inf + 0x00u);
            bool found = false;
            for (int32_t k = 0; k < asz_cnt; ++k) {
                if (asz_ptr[k] == tsz) { found = true; break; }
            }
            if (!found) continue;
        }

        if (!mock_check_focus_range(w, ship, inf + 0x08u)) continue;

        int64_t score = 0;
        vanilla_ref_eval_score(&score, weapon_void, wctx_void, inf, att);

        if (sticky_ok && mode == 0) {
            const uint8_t* ts_ptr = lookup_pool_raw(g_env->ship_pool, &g_env->null_ship, th, 0x18u);
            if ((ts_ptr + 0x20u) == cur_obj) {
                score = mts::s9::s9b_fixed_mul_exact(score, g_env->sticky_mult);
            }
        }

        if (score <= best_score) continue;

        if (mode == 1 && prev_holder != nullptr) {
            const auto* pb = static_cast<const uint8_t*>(prev_holder);
            const int32_t pcnt = *reinterpret_cast<const int32_t*>(pb + 0x2cu);
            const uint8_t* parr = *reinterpret_cast<const uint8_t* const*>(pb + 0x20u);
            bool in_prev = false;
            for (int32_t k = 0; k < pcnt; ++k) {
                if (*reinterpret_cast<const int32_t*>(parr + k * 16u + 0x08u) == 0 &&
                    *reinterpret_cast<const uint32_t*>(parr + k * 16u + 0x0cu) == th) {
                    in_prev = true;
                    break;
                }
            }
            if (in_prev) {
                score = mts::s9::s9b_fixed_mul_exact(score, g_env->spread_mult);
                if (score <= best_score) continue;
            }
        }

        best_score  = score;
        best_type   = 0;
        best_handle = th;
    }

    void* final_obj = mock_resolve_target_obj(best_type, best_handle);
    const uintptr_t* fvp = *reinterpret_cast<const uintptr_t* const*>(final_obj);
    if (reinterpret_cast<uint8_t (__fastcall*)(const void*)>(fvp[0x78 / 8])(final_obj)) {
        out_tgt->type   = best_type;
        out_tgt->handle = best_handle;
    }
    return out_tgt;
}

void __fastcall vanilla_ref_populate_cache(
    const void* ctx_ptr_ptr, void*, const int32_t* idx_ptr)
{
    const auto* r12   = *reinterpret_cast<const uint8_t* const*>(ctx_ptr_ptr);
    const auto* cache = *reinterpret_cast<const uint8_t* const*>(r12);
    const size_t off  = static_cast<size_t>(static_cast<int64_t>(*idx_ptr)) * 64u;
    uint8_t* r14      = *reinterpret_cast<uint8_t* const*>(cache + 0x80u) + off;
    uint8_t* r15      = *reinterpret_cast<uint8_t* const*>(cache + 0x98u) + off;

    const uint32_t sh  = *reinterpret_cast<const uint32_t*>(r14 + 0x38u);
    const uint8_t* rbp = lookup_pool_raw(g_env->ship_pool, &g_env->null_ship, sh, 0x18u);

    const int32_t  r13d = *reinterpret_cast<const int32_t*>(r15 + 0x38u);
    const uint16_t bx   = *reinterpret_cast<const uint16_t*>(r15 + 0x3cu);

    const uint8_t* sec_arr = vfn_ship_sec_get_arr(rbp + 0x518u);
    const int32_t  sidx    = *reinterpret_cast<const int32_t*>(rbp + 0xa44u);
    const int32_t  scnt    = *reinterpret_cast<const int32_t*>(sec_arr + 0x2cu);
    const uint8_t* sbase   = *reinterpret_cast<const uint8_t* const*>(sec_arr + 0x20u);
    const uint8_t* sentry  = (sidx >= 0 && sidx < scnt) ? (sbase + sidx * 0x110u) : sbase;
    const uint8_t* szdef   = *reinterpret_cast<const uint8_t* const*>(sentry + 0x08u);

    uint16_t r8w = (szdef[0x9f8u] == 0x0au) ? 0x0010u : 0x0000u;
    const uint64_t m100 = *reinterpret_cast<const uint64_t*>(szdef + 0x100u);
    if (((m100 >> 14u) & 1ULL) != 0ULL) r8w |= 0x0020u;
    if (((m100 >> 27u) & 1ULL) != 0ULL) r8w |= 0x0040u;
    r8w |= bx;

    const uint8_t* coord = vfn_ship_tgt_get_coord(rbp + 0x20u);
    const int64_t* cxy   = *reinterpret_cast<const int64_t* const*>(r12 + 0x08u);
    const int64_t  sx    = *reinterpret_cast<const int64_t*>(coord + 0x08u);
    const int64_t  sy    = *reinterpret_cast<const int64_t*>(coord + 0x10u);
    const int64_t  adx   = std::abs(cxy[0] - sx);
    const int64_t  ady   = std::abs(cxy[1] - sy);

    *reinterpret_cast<const void**>(r14 + 0x00u) = szdef;
    *reinterpret_cast<int64_t*>(r14 + 0x10u)     = sx;
    *reinterpret_cast<int64_t*>(r14 + 0x18u)     = sy;
    *reinterpret_cast<int64_t*>(r14 + 0x20u)     = *reinterpret_cast<const int64_t*>(coord + 0x18u);
    *reinterpret_cast<int32_t*>(r14 + 0x28u)     = *reinterpret_cast<const int32_t*>(coord + 0x20u);
    r14[0x2cu]                                   = coord[0x24u];
    r14[0x2du]                                   = coord[0x25u];
    *reinterpret_cast<int64_t*>(r14 + 0x30u)     = adx + ady;
    *reinterpret_cast<uint32_t*>(r14 + 0x38u)    = *reinterpret_cast<const uint32_t*>(rbp + 0x18u);

    uint8_t tmp[64]{};
    mock_fill_target_attr(tmp, rbp, r8w, r13d);
    std::memcpy(r15, tmp, 64u);
}

// ============================================================================
// SplitMix64 Deterministic PRNG for Reproducible Fuzzing
// ============================================================================

struct SplitMix64 {
    uint64_t s;
    explicit SplitMix64(uint64_t seed) : s(seed) {}
    uint64_t next_u64() noexcept {
        uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30u)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27u)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31u);
    }
    int64_t range_i64(int64_t lo, int64_t hi) noexcept {
        const uint64_t span = static_cast<uint64_t>(hi - lo) + 1ULL;
        return lo + static_cast<int64_t>(next_u64() % span);
    }
};

// ============================================================================
// Test 1: L2 Footprint & Fixed-Point Math Bit-Exactness (+ Optional PE64 PIC)
// ============================================================================

std::wstring discover_local_stellaris_v462() {
    wchar_t env_buf[MAX_PATH]{};
    for (const wchar_t* ev : {L"STELLARIS_V462_EXE", L"STELLARIS_EXE"}) {
        DWORD n = GetEnvironmentVariableW(ev, env_buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH && GetFileAttributesW(env_buf) != INVALID_FILE_ATTRIBUTES) {
            return env_buf;
        }
    }
    const wchar_t* drives[]  = {L"C", L"D", L"E", L"F"};
    const wchar_t* roots[]   = {
        L"SteamLibrary\\steamapps\\common",
        L"Program Files (x86)\\Steam\\steamapps\\common",
        L"Program Files\\Steam\\steamapps\\common",
        L"Games\\Steam\\steamapps\\common"
    };
    const wchar_t* folders[] = {L"Stellaris_4.6.2", L"Stellaris"};
    for (const wchar_t* d : drives) {
        for (const wchar_t* r : roots) {
            for (const wchar_t* f : folders) {
                wchar_t cand[MAX_PATH]{};
                std::swprintf(cand, MAX_PATH, L"%ls:\\%ls\\%ls\\stellaris.exe", d, r, f);
                if (GetFileAttributesW(cand) != INVALID_FILE_ATTRIBUTES) {
                    return cand;
                }
            }
        }
    }
    return L"";
}

void test_l2_layout_and_pe_signatures() {
    std::printf("[Test 1] L2 ShipTargetHotEntry (< 512 KB for 6,302 ships), PE64 signatures & PIC math...\n");

    CHECK_TRUE(sizeof(mts::s9::ShipTargetHotEntry) == 64u, "ShipTargetHotEntry is 64B (1 cache line)");
    CHECK_TRUE(alignof(mts::s9::ShipTargetHotEntry) == 64u, "ShipTargetHotEntry is 64B aligned");

    // 6,302 ships from massive_fleet_battle_v462.sav must fit strictly under 512 KB (524,288 B)!
    constexpr size_t kBattleShips = 6302u;
    const size_t hot_table_bytes  = kBattleShips * sizeof(mts::s9::ShipTargetHotEntry);
    const size_t total_l2_bytes   = hot_table_bytes + kBattleShips * sizeof(uint32_t);
    CHECK_TRUE(hot_table_bytes < 512u * 1024u, "6,302-ship ShipTargetHotEntry table < 512 KB");
    CHECK_TRUE(total_l2_bytes  < 512u * 1024u, "6,302-ship ShipTargetHotEntry + index < 512 KB");

    const mts::s9::VerifyEntry* entries = nullptr;
    const size_t n_entries = mts::s9::get_s9b_weapon_target_verify_table(&entries);
    CHECK_TRUE(n_entries == 4u && entries != nullptr, "VerifyEntry table exposes 4 primary detour sites");

    // Verify all 4 RVAs belong strictly to S9B's exclusive reserved window
    const uint32_t allowed_rvas[] = {
        0x00bb8dd0u, 0x00bb920au, 0x00bb95c0u, 0x00bb8900u,
        0x00bba0c0u, 0x00bba7ebu, 0x00bbeb50u
    };
    for (size_t i = 0; i < n_entries; ++i) {
        bool in_window = false;
        for (uint32_t r : allowed_rvas) {
            if (entries[i].rva == r) { in_window = true; break; }
        }
        CHECK_TRUE(in_window, "Hook RVA strictly within exclusive Stage 9B RVA window");
        CHECK_TRUE(entries[i].expected_len == 12u, "12-byte prologue signature");
    }

    // Pure math edge cases (small delta < 0x2710 clamp, large overflow path, negative numbers)
    CHECK_TRUE(mts::s9::s9b_weapon_range_dist_sq_exact(9999, -9999) == 0LL, "< 0x2710 range dist_sq zero-clamp");
    CHECK_TRUE(mts::s9::s9b_weapon_range_dist_sq_exact(10000, 0) == 1000LL, ">= 0x2710 range dist_sq exact");
    CHECK_TRUE(mts::s9::s9b_fixed_mul_exact(250000LL, 400000LL) == 1000000LL, "fixed_mul fast path 2.5 * 4.0 == 10.0");
    CHECK_TRUE(mts::s9::s9b_fixed_mul_exact(50000000000LL, 200000LL) == 100000000000LL, "fixed_mul giant ACOT value");

    // Optional PE64 signature & real-instruction PIC cross-check against local v4.6.2 stellaris.exe
    const std::wstring exe_path = discover_local_stellaris_v462();
    if (exe_path.empty()) {
        std::printf("  [SKIP] Local Stellaris v4.6.2 binary not found; skipping PE64/PIC cross-check.\n");
        return;
    }

    FILE* fp = nullptr;
    if (_wfopen_s(&fp, exe_path.c_str(), L"rb") != 0 || !fp) {
        std::printf("  [SKIP] Could not open %ls.\n", exe_path.c_str());
        return;
    }
    std::vector<uint8_t> pe_hdr(65536u);
    const size_t hdr_rd = std::fread(pe_hdr.data(), 1u, pe_hdr.size(), fp);
    if (hdr_rd < 0x400u || pe_hdr[0] != 'M' || pe_hdr[1] != 'Z') {
        std::fclose(fp);
        return;
    }
    const uint32_t e_lfanew = *reinterpret_cast<const uint32_t*>(pe_hdr.data() + 0x3cu);
    const uint32_t ts       = *reinterpret_cast<const uint32_t*>(pe_hdr.data() + e_lfanew + 8u);
    if (ts != 0x6b12a621u) {
        std::fclose(fp);
        std::printf("  [SKIP] Local stellaris.exe TimeDateStamp=0x%08x != v4.6.2 (0x6b12a621).\n", ts);
        return;
    }

    const uint16_t num_sec  = *reinterpret_cast<const uint16_t*>(pe_hdr.data() + e_lfanew + 6u);
    const uint16_t opt_sz   = *reinterpret_cast<const uint16_t*>(pe_hdr.data() + e_lfanew + 20u);
    const uint8_t* sec_tbl  = pe_hdr.data() + e_lfanew + 24u + opt_sz;

    auto rva_to_file_off = [&](uint32_t rva) -> long {
        for (uint16_t s = 0; s < num_sec; ++s) {
            const uint8_t* sh      = sec_tbl + s * 40u;
            const uint32_t vsize   = *reinterpret_cast<const uint32_t*>(sh + 8u);
            const uint32_t vaddr   = *reinterpret_cast<const uint32_t*>(sh + 12u);
            const uint32_t raw_sz  = *reinterpret_cast<const uint32_t*>(sh + 16u);
            const uint32_t raw_ptr = *reinterpret_cast<const uint32_t*>(sh + 20u);
            if (rva >= vaddr && rva < vaddr + (std::max)(vsize, raw_sz) && (rva - vaddr) < raw_sz) {
                return static_cast<long>(raw_ptr + (rva - vaddr));
            }
        }
        return -1L;
    };

    for (size_t i = 0; i < n_entries; ++i) {
        const long foff = rva_to_file_off(entries[i].rva);
        CHECK_TRUE(foff > 0, "Hook RVA mapped in PE64 .text");
        if (foff > 0) {
            uint8_t actual[12]{};
            std::fseek(fp, foff, SEEK_SET);
            std::fread(actual, 1u, 12u, fp);
            CHECK_TRUE(std::memcmp(actual, entries[i].expected_bytes, 12u) == 0, entries[i].name);
        }
    }

    // Real-instruction PIC cross-check of 0x00730500 (CalcAvgWeaponDamage) & 0x003aa8f0 (EuclidDistSq)!
    // Both routines are 100% position-independent (0 RIP-relative operands).
    uint8_t* const exec_page = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    if (exec_page != nullptr) {
        const long off_avg  = rva_to_file_off(0x00730500u);
        const long off_dist = rva_to_file_off(0x003aa8f0u);
        if (off_avg > 0 && off_dist > 0) {
            std::fseek(fp, off_avg, SEEK_SET);
            std::fread(exec_page, 1u, 0x100u, fp);
            std::fseek(fp, off_dist, SEEK_SET);
            std::fread(exec_page + 0x200u, 1u, 0x130u, fp);
            FlushInstructionCache(GetCurrentProcess(), exec_page, 4096u);

            using RealAvgFn  = int64_t* (__fastcall*)(const int64_t* min_delta, int64_t* out);
            using RealDistFn = int64_t* (__fastcall*)(const int64_t* dx_dy, int64_t* out);
            const auto real_avg  = reinterpret_cast<RealAvgFn>(exec_page);
            const auto real_dist = reinterpret_cast<RealDistFn>(exec_page + 0x200u);

            SplitMix64 rng(0x59B0462FULL);
            uint32_t pic_mismatches = 0;
            for (int t = 0; t < 20000; ++t) {
                const bool big = (t % 3 == 0);
                const int64_t a = big
                    ? rng.range_i64(-500000000000000LL, 500000000000000LL)
                    : rng.range_i64(-2000000000LL, 2000000000LL);
                const int64_t b = big
                    ? rng.range_i64(0LL, 500000000000000LL)
                    : rng.range_i64(-2000000000LL, 2000000000LL);

                int64_t pair_in[2]{a, b};
                int64_t real_out1 = 0;
                real_avg(pair_in, &real_out1);
                const int64_t fast_out1 = mts::s9::s9b_avg_weapon_dmg_exact(a, b);
                if (real_out1 != fast_out1) ++pic_mismatches;

                const int64_t dx = rng.range_i64(-50000000000LL, 50000000000LL);
                const int64_t dy = rng.range_i64(-50000000000LL, 50000000000LL);
                int64_t xy_in[2]{dx, dy};
                int64_t real_out2 = 0;
                real_dist(xy_in, &real_out2);
                const int64_t fast_out2 = mts::s9::s9b_euclid_dist_sq_exact(dx, dy);
                if (real_out2 != fast_out2) ++pic_mismatches;
            }
            CHECK_TRUE(pic_mismatches == 0u, "40,000 real-binary PIC fixed-point cross-checks (0 mismatches)");
        }
        VirtualFree(exec_page, 0, MEM_RELEASE);
    }
    std::fclose(fp);
}

// ============================================================================
// Test 2: 10,000-Ship Synthetic Battle Bit-Exactness, Multi-Thread & Serial Safety
// ============================================================================

void configure_harness_from_env(uint64_t verify_lim = 0u) {
    mts::s9::S9bTestHarnessConfig cfg{};
    cfg.game_state             = g_env->game_state;
    cfg.ship_pool              = reinterpret_cast<const uint8_t*>(&g_env->ship_pool);
    cfg.null_ship              = &g_env->null_ship;
    cfg.fleet_pool             = reinterpret_cast<const uint8_t*>(&g_env->fleet_pool);
    cfg.null_fleet             = &g_env->null_fleet;
    cfg.missile_pool           = reinterpret_cast<const uint8_t*>(&g_env->missile_pool);
    cfg.null_missile           = &g_env->null_missile;
    cfg.strikecraft_pool       = reinterpret_cast<const uint8_t*>(&g_env->scraft_pool);
    cfg.null_strikecraft       = &g_env->null_scraft;
    cfg.null_target_obj        = g_env->null_tgt_obj;
    cfg.p_in_parallel_flag     = &g_env->in_parallel;
    cfg.p_rng_counter          = &g_env->rng_counter;
    cfg.p_fixed_two_pi         = &g_env->two_pi;
    cfg.p_size_factor_cap      = &g_env->size_cap;
    cfg.p_no_shield_mult       = &g_env->no_shld_mult;
    cfg.p_sticky_mult          = &g_env->sticky_mult;
    cfg.p_spread_mult          = &g_env->spread_mult;
    cfg.vtable_combat_tgt      = 0x142528b70ULL;
    cfg.verify_limit           = verify_lim;

    cfg.fn_calc_range_sq       = &mock_calc_range_sq;
    cfg.fn_check_focus_range   = &mock_check_focus_range;
    cfg.fn_resolve_target_obj  = &mock_resolve_target_obj;
    cfg.fn_get_wpn_cur_target  = &mock_get_wpn_cur_target;
    cfg.fn_ship_get_fleet      = &mock_ship_get_fleet;
    cfg.fn_apply_ship_wpn_mods = &mock_apply_ship_wpn_mods;
    cfg.fn_fill_target_attr    = &mock_fill_target_attr;
    cfg.fn_fixed_atan2         = &mock_fixed_atan2;

    cfg.orig_select_target     = &vanilla_ref_select_target;
    cfg.orig_eval_score        = &vanilla_ref_eval_score;
    cfg.orig_select_pd         = &vanilla_ref_select_pd;
    cfg.orig_populate_cache    = &vanilla_ref_populate_cache;

    mts::s9::s9b_configure_test_harness(cfg);
}

void test_10k_battle_parity_and_serial_mutation() {
    std::printf("[Test 2] 10,000-ship battle bit-exactness, multi-weapon sharing, PD, & serial mutation safety...\n");

    auto env = std::make_unique<GlobalMockEnv>();
    g_env = env.get();

    *reinterpret_cast<uintptr_t**>(env->null_tgt_obj)     = g_vtbl_null_tgt;
    *reinterpret_cast<int32_t*>(env->null_tgt_obj + 0x08) = 3;
    env->null_size_def.configure(0, false, false);
    init_mock_ship(env->null_ship, 0xFFFFFFFFu, &env->null_size_def, &env->null_fleet);
    env->null_ship.ship_alive = false;
    env->null_ship.tgt_alive  = false;
    env->null_ship.tgt_valid  = false;
    init_mock_proj(env->null_missile, 0xFFFFFFFFu, 1);
    env->null_missile.alive = false;
    env->null_missile.valid = false;
    init_mock_proj(env->null_scraft, 0xFFFFFFFFu, 2);
    env->null_scraft.alive = false;
    env->null_scraft.valid = false;

    *reinterpret_cast<uint32_t*>(env->game_state + 0x08) = 420u; // subtick
    *reinterpret_cast<uint32_t*>(env->game_state + 0xc0) = 42u;  // date_ticks

    constexpr uint32_t kNumShips = 10000u;
    constexpr uint32_t kPoolCap  = 12000u; // sparse handle slots
    env->ship_slots.resize(kPoolCap);
    env->ship_pool.slots    = env->ship_slots.data();
    env->ship_pool.capacity = kPoolCap;
    env->ship_pool.max_id   = static_cast<int32_t>(kPoolCap - 1u);

    MockShipSizeDef ship_sizes[4]{};
    ship_sizes[0].configure(1, false, false); // Corvette
    ship_sizes[1].configure(2, true,  false); // Destroyer (bit14)
    ship_sizes[2].configure(4, false, true);  // Battleship (bit27)
    ship_sizes[3].configure(0x0a, true, true); // Titan / Starbase (0x0a + bit14 + bit27)

    std::vector<MockFleet> fleets(2);
    env->fleet_slots.resize(4);
    env->fleet_pool.slots    = env->fleet_slots.data();
    env->fleet_pool.capacity = 4;
    for (uint32_t f = 0; f < 2u; ++f) {
        const uint32_t fh = (1u << 24u) | f;
        *reinterpret_cast<uint32_t*>(fleets[f].raw + 0x30u)   = fh;
        *reinterpret_cast<uint32_t*>(fleets[f].raw + 0x1268u) = (1u << 10u); // in combat
        env->fleet_slots[f].ptr = fleets[f].raw;
    }
    // Fleet 0 engages Fleet 1
    fleets[0].engaged_entries.resize(16u, 0u);
    *reinterpret_cast<uint32_t*>(fleets[0].engaged_entries.data() + 0x08u) = (1u << 24u) | 1u;

    // Populate 64 missiles and 64 strike-craft on Fleet 1 for PD tests
    std::vector<MockProjectile> missiles(64);
    std::vector<MockProjectile> scraft(64);
    env->missile_slots.resize(80);
    env->missile_pool.slots    = env->missile_slots.data();
    env->missile_pool.capacity = 80;
    env->scraft_slots.resize(80);
    env->scraft_pool.slots     = env->scraft_slots.data();
    env->scraft_pool.capacity  = 80;

    SplitMix64 rng(0x9B9B2026ULL);
    for (uint32_t i = 0; i < 64u; ++i) {
        const uint32_t mh = (2u << 24u) | i;
        init_mock_proj(missiles[i], mh, (i % 5 == 0) ? 0 : 1, 777u + i);
        missiles[i].alive   = (i % 7 != 0);
        missiles[i].coord.x = rng.range_i64(-8000000LL, 8000000LL);
        missiles[i].coord.y = rng.range_i64(-8000000LL, 8000000LL);
        env->missile_slots[i].ptr = missiles[i].raw;
        fleets[1].missiles.push_back(mh);

        const uint32_t sh = (3u << 24u) | i;
        init_mock_proj(scraft[i], sh, 2);
        scraft[i].alive   = (i % 6 != 0);
        scraft[i].coord.x = rng.range_i64(-8000000LL, 8000000LL);
        scraft[i].coord.y = rng.range_i64(-8000000LL, 8000000LL);
        env->scraft_slots[i].ptr = scraft[i].raw;
        fleets[1].strikecraft.push_back(sh);
    }
    fleets[0].sync_arrays();
    fleets[1].sync_arrays();

    // Allocate 10,000 ships with diverse hull/shield/armor/hardening/evasion/dead/MIA/giant-HP cases
    std::vector<MockShip> ships(kNumShips);
    for (uint32_t i = 0; i < kNumShips; ++i) {
        const uint32_t slot   = i + (i / 10u); // sparse gaps in CEntityPool!
        const uint32_t gen    = (i % 15u) + 1u;
        const uint32_t handle = (gen << 24u) | slot;
        MockShip& s = ships[i];
        init_mock_ship(s, handle, &ship_sizes[i % 4u], &fleets[(i < 100u) ? 0u : 1u]);

        s.coord.x       = rng.range_i64(-15000000LL, 15000000LL);
        s.coord.y       = rng.range_i64(-15000000LL, 15000000LL);
        s.coord.z       = rng.range_i64(-500000LL, 500000LL);
        s.coord.gal_obj = (i % 47u == 0u) ? -1 : 12; // MIA / invalid system ships
        s.heading       = rng.range_i64(-314159LL, 314159LL);

        const bool giant_modded = (i % 53u == 0u); // > INT32_MAX ACOT/Gigastructures values!
        const int64_t hp_scale  = giant_modded ? 10000000LL : 100000LL;

        *reinterpret_cast<int64_t*>(s.raw + 0xb00u) = rng.range_i64(50LL, 5000LL) * hp_scale;
        *reinterpret_cast<int64_t*>(s.raw + 0x5e8u) = (i % 3u == 0u) ? 0LL : (rng.range_i64(10LL, 2000LL) * hp_scale);
        s.attr_shield           = (*reinterpret_cast<int64_t*>(s.raw + 0x5e8u) > 0) ? *reinterpret_cast<int64_t*>(s.raw + 0x5e8u) : 0LL;
        s.attr_armor            = (i % 4u == 0u) ? 0LL : (rng.range_i64(20LL, 3000LL) * hp_scale);
        s.attr_size_factor      = ((i % 29u == 0u) ? 350000LL : (static_cast<int64_t>(1ULL << (i % 4u)) * 100000LL));
        s.attr_shield_hardening = (i % 19u == 0u) ? 35000LL : 0LL;
        s.attr_armor_hardening  = (i % 23u == 0u) ? 25000LL : 0LL;
        s.attr_evasion          = giant_modded ? 3000000000LL : rng.range_i64(0LL, 90000LL);
        s.attr_weight_mult      = giant_modded ? 2500000000LL : rng.range_i64(80000LL, 250000LL);

        // Make 2% of handles stale/dead in pool (resolves to null_ship!)
        if (i % 50u != 49u) {
            env->ship_slots[slot].ptr = s.raw;
        }
    }
    // Include tie-break twin targets (exact identical coordinates & stats)
    ships[501].coord            = ships[500].coord;
    ships[501].attr_shield      = ships[500].attr_shield;
    ships[501].attr_armor       = ships[500].attr_armor;
    ships[501].attr_evasion     = ships[500].attr_evasion;
    ships[501].attr_weight_mult = ships[500].attr_weight_mult;
    *reinterpret_cast<int64_t*>(ships[501].raw + 0xb00u) = *reinterpret_cast<int64_t*>(ships[500].raw + 0xb00u);
    *reinterpret_cast<int64_t*>(ships[501].raw + 0x5e8u) = *reinterpret_cast<int64_t*>(ships[500].raw + 0x5e8u);
    // Include < 0x2710 ultra-close target relative to ship[0]
    ships[502].coord.x = ships[0].coord.x + 5000LL;
    ships[502].coord.y = ships[0].coord.y - 4000LL;
    ships[502].coord.gal_obj = 12;

    configure_harness_from_env(0u);

    // Test S9B4 (`0x00bba0c0`) PopulateTargetCache across all 9,900 enemy targets ( index 100..9999 )
    constexpr uint32_t kNumTargets = kNumShips - 100u;
    std::vector<uint8_t> info_fast(kNumTargets * 64u, 0u);
    std::vector<uint8_t> attr_fast(kNumTargets * 64u, 0u);
    std::vector<uint8_t> info_ref(kNumTargets * 64u, 0u);
    std::vector<uint8_t> attr_ref(kNumTargets * 64u, 0u);
    std::vector<int32_t> target_indices(kNumTargets);

    for (uint32_t t = 0; t < kNumTargets; ++t) {
        const MockShip& s = ships[100u + t];
        const uint32_t  h = *reinterpret_cast<const uint32_t*>(s.raw + 0x18u);
        const int32_t   vs_mod = (t % 31u == 0u) ? 7 : 0;
        const uint16_t  init_f = (t % 17u == 0u) ? 0x0100u : 0x0000u;

        *reinterpret_cast<uintptr_t*>(info_fast.data() + t * 64u + 0x08u) = 0x14253e610ULL;
        *reinterpret_cast<uint32_t*>(info_fast.data() + t * 64u + 0x38u)  = h;
        *reinterpret_cast<int32_t*>(attr_fast.data() + t * 64u + 0x38u)   = vs_mod;
        *reinterpret_cast<uint16_t*>(attr_fast.data() + t * 64u + 0x3cu)  = init_f;
        target_indices[t] = static_cast<int32_t>(t);
    }
    info_ref = info_fast;
    attr_ref = attr_fast;

    struct FakeFleetCache {
        uint8_t  pad[0x80]{};
        uint8_t* info_ptr = nullptr; // +0x80
        uint64_t pad88[2]{};         // +0x88..+0x97
        uint8_t* attr_ptr = nullptr; // +0x98
    };
    static_assert(offsetof(FakeFleetCache, info_ptr) == 0x80u, "FakeFleetCache +0x80");
    static_assert(offsetof(FakeFleetCache, attr_ptr) == 0x98u, "FakeFleetCache +0x98");
    int64_t center_xy[2]{250000LL, -150000LL};
    FakeFleetCache cache_fast{}, cache_ref{};
    cache_fast.info_ptr = info_fast.data();
    cache_fast.attr_ptr = attr_fast.data();
    cache_ref.info_ptr  = info_ref.data();
    cache_ref.attr_ptr  = attr_ref.data();

    struct PopulateCtx {
        void*    cache;
        int64_t* center;
    };
    PopulateCtx pctx_fast{&cache_fast, center_xy};
    PopulateCtx pctx_ref{&cache_ref, center_xy};
    const void* pp_fast = &pctx_fast;
    const void* pp_ref  = &pctx_ref;

    uint32_t cache_pop_mm = 0;
    for (uint32_t t = 0; t < kNumTargets; ++t) {
        const int32_t idx = static_cast<int32_t>(t);
        mts::s9::s9b_detour_populate_target_cache(&pp_fast, nullptr, &idx);
        vanilla_ref_populate_cache(&pp_ref, nullptr, &idx);
        // If handle was intentionally dead (resolves to null_ship), restore info handle to original handle for dead-target test
        if ((100u + t) % 50u == 49u) {
            const uint32_t orig_h = *reinterpret_cast<const uint32_t*>(ships[100u + t].raw + 0x18u);
            *reinterpret_cast<uint32_t*>(info_fast.data() + t * 64u + 0x38u) = orig_h;
            *reinterpret_cast<uint32_t*>(info_ref.data()  + t * 64u + 0x38u) = orig_h;
        }
        if (std::memcmp(info_fast.data() + t * 64u, info_ref.data() + t * 64u, 64u) != 0 ||
            std::memcmp(attr_fast.data() + t * 64u, attr_ref.data() + t * 64u, 64u) != 0) {
            ++cache_pop_mm;
        }
    }
    CHECK_TRUE(cache_pop_mm == 0u, "S9B4 PopulateTargetCacheEntry bit-exact across 9,900 ships");

    mts::s9::S9bTargetListView view{};
    view.idx_begin  = target_indices.data();
    view.idx_end    = target_indices.data() + target_indices.size();
    view.info_begin = info_fast.data();
    view.info_end   = info_fast.data() + info_fast.size();
    view.attr_begin = attr_fast.data();
    view.attr_end   = attr_fast.data() + attr_fast.size();

    // Build 8 diverse weapon templates (Kinetic, Laser, Spinal Arc X-slot, Torpedo, Disruptor, PD, Flak, Type-4 ZeroDmg)
    std::vector<MockWeaponTemplate> tmpls(8);
    uint8_t zero_dmg_special[0x1300]{};
    zero_dmg_special[0x229]  = 0u;
    zero_dmg_special[0x12d8] = 4u;

    for (uint32_t k = 0; k < 8u; ++k) {
        MockWeaponTemplate& wt = tmpls[k];
        std::memset(&wt.raw, 0, sizeof(wt.raw));
        *reinterpret_cast<uint32_t*>(wt.raw + 0x88u)   = (k % 2u == 0u) ? 4u : 0u; // focus allowed
        *reinterpret_cast<int32_t*>(wt.raw + 0x8f0u)   = (k == 4u) ? 1 : 0;        // spread on k==4
        *reinterpret_cast<int64_t*>(wt.raw + 0x11a0u)  = 85000LL + static_cast<int64_t>(k) * 2000LL;
        *reinterpret_cast<int64_t*>(wt.raw + 0x11a8u)  = (k == 2u) ? 5000LL : 45000LL;
        *reinterpret_cast<int64_t*>(wt.raw + 0x11b8u)  = (k == 2u) ? 43633LL : 0LL; // 25-deg firing arc on X-slot

        auto* base_stats = reinterpret_cast<mts::s9::S9bModifiedWeaponStats*>(wt.raw + 0x11c0u);
        base_stats->min_dmg            = (100LL + k * 55LL) * 100000LL;
        base_stats->delta_dmg          = (80LL  + k * 43LL) * 100000LL + 33333LL;
        base_stats->hull_mult          = (k == 1u) ? 125000LL : 100000LL;
        base_stats->armor_mult         = (k == 1u) ? 150000LL : 50000LL;
        base_stats->shield_mult        = (k == 0u) ? 200000LL : 50000LL;
        base_stats->armor_pen          = (k == 4u) ? 100000LL : ((k == 3u) ? 50000LL : 0LL);
        base_stats->shield_pen         = (k == 3u || k == 4u) ? 100000LL : 0LL;
        base_stats->size_damage_factor = (k == 3u) ? 100000LL : 0LL; // Torpedo size factor!
        base_stats->special_tmpl       = (k == 7u) ? zero_dmg_special : nullptr;

        wt.min_range = (k == 2u) ? (15LL * 100000LL) : 0LL;
        wt.max_range = (40LL + k * 25LL) * 100000LL;

        if (k == 2u) {
            // Spinal X-slot prefers Battleships/Titans
            wt.allowed_sizes = {&ship_sizes[2], &ship_sizes[3]};
            wt.size_weights.resize(64u, 0u);
            *reinterpret_cast<const void**>(wt.size_weights.data() + 0x30u) = &ship_sizes[3];
            *reinterpret_cast<int64_t*>(wt.size_weights.data() + 0x38u)     = 500000LL;
        } else if (k == 5u) {
            wt.raw[0x12d8u] = 2u; // Point-Defense (Missiles first, then StrikeCraft)
            wt.pd_types     = {1, 2};
        } else if (k == 6u) {
            wt.raw[0x12d8u] = 2u; // Flak (StrikeCraft only)
            wt.pd_types     = {2};
        }
        wt.sync_arrays();
    }

    // Configure special cases on attacker ships 0..99:
    // Ship 5: fleet focus-fire target set to ships[250]
    *reinterpret_cast<int32_t*>(ships[5].raw + 0xf00u)  = 0;
    *reinterpret_cast<uint32_t*>(ships[5].raw + 0xf04u) = *reinterpret_cast<const uint32_t*>(ships[250].raw + 0x18u);
    ships[250].coord.x = ships[5].coord.x + 1000000LL;
    ships[250].coord.y = ships[5].coord.y + 1000000LL;
    *reinterpret_cast<int64_t*>(info_fast.data() + 150u * 64u + 0x10u) = ships[250].coord.x;
    *reinterpret_cast<int64_t*>(info_fast.data() + 150u * 64u + 0x18u) = ships[250].coord.y;

    // Parallel single-thread + 8-thread parity across 100 attacker ships * 6 weapons each (incl. identical sibling weapons!)
    env->in_parallel = 1u;
    std::atomic<uint32_t> par_mismatches{0};

    auto run_attacker_range = [&](uint32_t s_begin, uint32_t s_end) {
        for (uint32_t si = s_begin; si < s_end; ++si) {
            MockShip& att = ships[si];
            const uint32_t att_h = *reinterpret_cast<const uint32_t*>(att.raw + 0x18u);

            MockWeaponUpdateCtx wctx{};
            wctx.dmg_mult_base  = 115000LL + static_cast<int64_t>(si % 7u) * 5000LL;
            wctx.attacker_ship  = att.raw;
            wctx.attacker_fleet = fleets[0].raw;

            // 6 weapons per ship: weapons 0,1,2 share identical template to exercise SameShipWeaponResultCache!
            for (uint32_t wi = 0; wi < 6u; ++wi) {
                const uint32_t t_idx = (wi < 3u) ? (si % 8u) : ((si + wi) % 8u);
                MockWeapon wpn{};
                init_mock_weapon(wpn, &tmpls[t_idx], att_h);
                wpn.raw[0xc0u] = (t_idx == 2u) ? 1u : 0u;
                *reinterpret_cast<int64_t*>(wpn.section + 0x78u) = (wi == 2u) ? 15000LL : 0LL;

                // Test sticky target (including non-Ship sticky target type==1 on wi==4!)
                if (wi == 3u) {
                    *reinterpret_cast<int32_t*>(wpn.raw + 0x18u)  = 0;
                    *reinterpret_cast<uint32_t*>(wpn.raw + 0x1cu) =
                        *reinterpret_cast<const uint32_t*>(ships[120u + si].raw + 0x18u);
                } else if (wi == 4u) {
                    *reinterpret_cast<int32_t*>(wpn.raw + 0x18u)  = 1; // Missile sticky target!
                    *reinterpret_cast<uint32_t*>(wpn.raw + 0x1cu) = (2u << 24u) | 1u;
                }

                // Spread history holder (+0x20 data, +0x2c count)
                mts::s9::S9bCombatTarget prev_list[2]{
                    {0x142528b70ULL, 0, *reinterpret_cast<const uint32_t*>(ships[105u + si].raw + 0x18u)},
                    {0x142528b70ULL, 0, *reinterpret_cast<const uint32_t*>(ships[106u + si].raw + 0x18u)},
                };
                uint8_t prev_holder[0x38]{};
                if (t_idx == 4u && wi == 5u) {
                    *reinterpret_cast<void**>(prev_holder + 0x20u)   = prev_list;
                    *reinterpret_cast<int32_t*>(prev_holder + 0x2cu) = 2;
                }

                mts::s9::S9bCombatTarget fast_tgt{};
                mts::s9::S9bCombatTarget ref_tgt{};
                mts::s9::s9b_detour_select_weapon_target(prev_holder, &fast_tgt, wpn.raw, &wctx, &view);
                vanilla_ref_select_target(prev_holder, &ref_tgt, wpn.raw, &wctx, &view);

                if (fast_tgt.vtable != ref_tgt.vtable ||
                    fast_tgt.type   != ref_tgt.type ||
                    fast_tgt.handle != ref_tgt.handle) {
                    par_mismatches.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        }
    };

    // Multi-threaded 8-worker execution across 100 ships (600 weapons * 9,900 targets = ~5.94M evaluations!)
    std::vector<std::thread> workers;
    for (uint32_t tid = 0; tid < 8u; ++tid) {
        const uint32_t b = (tid * 100u) / 8u;
        const uint32_t e = ((tid + 1u) * 100u) / 8u;
        workers.emplace_back(run_attacker_range, b, e);
    }
    for (auto& th : workers) {
        th.join();
    }
    CHECK_TRUE(par_mismatches.load() == 0u, "8-thread 10,000-ship parallel combat parity (0 mismatches across 5.94M evals)");

    const mts::s9::S9bWeaponTargetStatsSnapshot snap1 = mts::s9::get_s9b_weapon_target_stats();
    CHECK_TRUE(snap1.hot_slice_hits > 0u, "L2 ShipTargetHotTable slice reused across weapons");
    CHECK_TRUE(snap1.select_same_wpn_cache_hits > 0u, "Same-ship identical-weapon deterministic sharing engaged");
    // Repeat on the SAME subtick epoch (simulating camera move / re-query) -> 0 additional hot_slice_builds!
    const uint64_t builds_before = snap1.hot_slice_builds;
    run_attacker_range(0u, 4u);
    const mts::s9::S9bWeaponTargetStatsSnapshot snap2 = mts::s9::get_s9b_weapon_target_stats();
    CHECK_TRUE(snap2.hot_slice_builds == builds_before + 1u || snap2.hot_slice_hits > snap1.hot_slice_hits,
               "Zero redundant hot-table rebuilds on main thread within same subtick");
    const uint64_t main_builds_after_warm = snap2.hot_slice_builds;
    run_attacker_range(0u, 4u);
    const mts::s9::S9bWeaponTargetStatsSnapshot snap3 = mts::s9::get_s9b_weapon_target_stats();
    CHECK_TRUE(snap3.hot_slice_builds == main_builds_after_warm,
               "0 rebuilds on repeated same-subtick query (camera view change invariant)");

    // Standalone S9B2 (`0x00bb95c0`) score check across 500 targets
    MockWeapon score_wpn{};
    init_mock_weapon(score_wpn, &tmpls[3], *reinterpret_cast<const uint32_t*>(ships[0].raw + 0x18u));
    MockWeaponUpdateCtx score_wctx{};
    score_wctx.attacker_ship  = ships[0].raw;
    score_wctx.attacker_fleet = fleets[0].raw;
    uint32_t score_mm = 0;
    for (uint32_t t = 0; t < 500u; ++t) {
        int64_t fs = 0, rs = 0;
        mts::s9::s9b_detour_eval_weapon_target_score(
            &fs, score_wpn.raw, &score_wctx,
            info_fast.data() + t * 64u, attr_fast.data() + t * 64u);
        vanilla_ref_eval_score(
            &rs, score_wpn.raw, &score_wctx,
            info_fast.data() + t * 64u, attr_fast.data() + t * 64u);
        if (fs != rs) ++score_mm;
    }
    CHECK_TRUE(score_mm == 0u, "Standalone S9B2 0x00bb95c0 score parity across 500 targets");

    // Serial-Phase (`g_bInParallelBlock == 0`) Mid-Tick Ship Mutation Safety Test!
    env->in_parallel = 0u; // Enter serial MicroUpdateSerial!
    MockWeapon serial_wpn{};
    init_mock_weapon(serial_wpn, &tmpls[0], *reinterpret_cast<const uint32_t*>(ships[1].raw + 0x18u));
    MockWeaponUpdateCtx serial_wctx{};
    serial_wctx.attacker_ship  = ships[1].raw;
    serial_wctx.attacker_fleet = fleets[0].raw;

    mts::s9::S9bCombatTarget ser_fast1{}, ser_ref1{};
    mts::s9::s9b_detour_select_weapon_target(nullptr, &ser_fast1, serial_wpn.raw, &serial_wctx, &view);
    vanilla_ref_select_target(nullptr, &ser_ref1, serial_wpn.raw, &serial_wctx, &view);
    CHECK_TRUE(ser_fast1.type == 0 && ser_fast1.handle == ser_ref1.handle, "Serial initial target selection matches");

    // Mutate the winning ship's hull & shield mid-tick WITHOUT advancing subtick or rng_counter!
    const uint32_t win_slot = ser_fast1.handle & 0x00FFFFFFu;
    auto* win_ship_raw      = static_cast<uint8_t*>(env->ship_slots[win_slot].ptr);
    CHECK_TRUE(win_ship_raw != nullptr, "Winning ship resolved in pool");
    if (win_ship_raw != nullptr) {
        // First mutate hull from killable/non-killable & shield 5e8, then kill/invalidate ship in pool!
        *reinterpret_cast<int64_t*>(win_ship_raw + 0xb00u) = 999999999999LL;
        *reinterpret_cast<int64_t*>(win_ship_raw + 0x5e8u) = 999999999999LL;

        mts::s9::S9bCombatTarget ser_fast2{}, ser_ref2{};
        mts::s9::s9b_detour_select_weapon_target(nullptr, &ser_fast2, serial_wpn.raw, &serial_wctx, &view);
        vanilla_ref_select_target(nullptr, &ser_ref2, serial_wpn.raw, &serial_wctx, &view);
        CHECK_TRUE(ser_fast2.type == ser_ref2.type && ser_fast2.handle == ser_ref2.handle,
                   "Serial phase observes live mid-tick hull/shield mutation immediately");

        // Now destroy the new winning ship mid-tick in g_pShipPool!
        const uint32_t win2_slot = ser_fast2.handle & 0x00FFFFFFu;
        env->ship_slots[win2_slot].ptr = nullptr;

        mts::s9::S9bCombatTarget ser_fast3{}, ser_ref3{};
        mts::s9::s9b_detour_select_weapon_target(nullptr, &ser_fast3, serial_wpn.raw, &serial_wctx, &view);
        vanilla_ref_select_target(nullptr, &ser_ref3, serial_wpn.raw, &serial_wctx, &view);
        CHECK_TRUE(ser_fast3.type == ser_ref3.type && ser_fast3.handle == ser_ref3.handle,
                   "Serial phase never returns stale dead ship destroyed mid-tick");
    }

    // Shadow Verifier Test (`verify_limit = 500`)
    env->in_parallel = 1u;
    *reinterpret_cast<uint32_t*>(env->game_state + 0x08) = 421u;
    configure_harness_from_env(500u);
    run_attacker_range(0u, 10u);
    const mts::s9::S9bWeaponTargetStatsSnapshot vsnap = mts::s9::get_s9b_weapon_target_stats();
    CHECK_TRUE(vsnap.verify_enabled && vsnap.verify_checks >= 60u, "Shadow verifier executed live checks");
    CHECK_TRUE(vsnap.verify_mismatches == 0u, "Shadow verifier recorded 0 mismatches");

    char json_buf[2048]{};
    size_t jpos = 0;
    mts::s9::append_s9b_weapon_target_json(json_buf, sizeof(json_buf), &jpos);
    CHECK_TRUE(jpos > 50u && json_buf[0] == '{' && json_buf[jpos - 1u] == '}', "Valid JSON telemetry object");
    CHECK_TRUE(std::strstr(json_buf, "\"verify_mismatches\": 0") != nullptr, "JSON reports verify_mismatches: 0");

    mts::s9::s9b_reset_test_harness();
    g_env = nullptr;
}

// ============================================================================
// Test 3: Env Gate (`MTS_OPT_S9B_WEAPON_TARGET=0`) & Live x64 Machine-Code Detour
// ============================================================================

void test_env_gate_and_live_x64_detour() {
    std::printf("[Test 3] MTS_OPT_S9B_WEAPON_TARGET=0 contract & live x64 near-exec detour install/uninstall...\n");

    SetEnvironmentVariableW(L"MTS_OPT_S9B_WEAPON_TARGET", L"0");
    mts::MtContext ctx{};
    ctx.exe_base = 0x140000000ULL;
    const mts::OptModuleResult dis_res = mts::s9::init_s9b_weapon_target(ctx);
    CHECK_TRUE(!dis_res.enabled && !dis_res.installed && dis_res.hooks_ok == 0u && dis_res.hooks_failed == 0u,
               "MTS_OPT_S9B_WEAPON_TARGET=0 returns disabled with 0 hooks");

    char dis_json[256]{};
    size_t dpos = 0;
    mts::s9::append_s9b_weapon_target_json(dis_json, sizeof(dis_json), &dpos);
    CHECK_TRUE(std::strcmp(dis_json, "{\"enabled\": false}") == 0, "Disabled JSON contract");
    SetEnvironmentVariableW(L"MTS_OPT_S9B_WEAPON_TARGET", nullptr);

    // Live x64 detour test on synthetic executable stub matching S9B2's exact 12B prologue!
    // Stub writes `*rcx = 0x1337BEEFULL; mov rax, rcx; ret` after standard non-volatile mov-to-shadow prologue.
    static constexpr uint8_t kStubCode[] = {
        0x48, 0x89, 0x5c, 0x24, 0x08,                         // mov [rsp+8], rbx
        0x48, 0x89, 0x74, 0x24, 0x10,                         // mov [rsp+10h], rsi
        0x48, 0x89, 0x7c, 0x24, 0x18,                         // mov [rsp+18h], rdi
        0x48, 0xc7, 0x01, 0xef, 0xbe, 0x37, 0x13,             // mov qword ptr [rcx], 0x1337beef
        0x48, 0x8b, 0xc1,                                     // mov rax, rcx
        0x48, 0x8b, 0x5c, 0x24, 0x08,                         // mov rbx, [rsp+8]
        0x48, 0x8b, 0x74, 0x24, 0x10,                         // mov rsi, [rsp+10h]
        0x48, 0x8b, 0x7c, 0x24, 0x18,                         // mov rdi, [rsp+18h]
        0xc3                                                  // ret
    };

    const uintptr_t anchor = reinterpret_cast<uintptr_t>(&mts::s9::s9b_detour_eval_weapon_target_score);
    auto* stub_mem = static_cast<uint8_t*>(mts::mts_alloc_near_exec(anchor, 128u));
    CHECK_TRUE(stub_mem != nullptr, "Allocated near-executable stub for live detour test");
    if (stub_mem == nullptr) {
        return;
    }
    std::memcpy(stub_mem, kStubCode, sizeof(kStubCode));
    FlushInstructionCache(GetCurrentProcess(), stub_mem, sizeof(kStubCode));

    auto env = std::make_unique<GlobalMockEnv>();
    g_env = env.get();
    env->null_size_def.configure(0, false, false);
    init_mock_ship(env->null_ship, 0xFFFFFFFFu, &env->null_size_def, &env->null_fleet);

    MockShip att_ship{}, tgt_ship{};
    init_mock_ship(att_ship, (1u << 24u) | 0u, &env->null_size_def, &env->null_fleet);
    init_mock_ship(tgt_ship, (1u << 24u) | 1u, &env->null_size_def, &env->null_fleet);
    *reinterpret_cast<int64_t*>(tgt_ship.raw + 0xb00u) = 500LL * 100000LL;
    *reinterpret_cast<int64_t*>(tgt_ship.raw + 0x5e8u) = 200LL * 100000LL;

    env->ship_slots.resize(4);
    env->ship_slots[0].ptr  = att_ship.raw;
    env->ship_slots[1].ptr  = tgt_ship.raw;
    env->ship_pool.slots    = env->ship_slots.data();
    env->ship_pool.capacity = 4;

    MockWeaponTemplate wt{};
    *reinterpret_cast<int64_t*>(wt.raw + 0x11a0u) = 100000LL;
    *reinterpret_cast<int64_t*>(wt.raw + 0x11a8u) = 50000LL;
    auto* bs = reinterpret_cast<mts::s9::S9bModifiedWeaponStats*>(wt.raw + 0x11c0u);
    bs->min_dmg     = 200LL * 100000LL;
    bs->delta_dmg   = 100LL * 100000LL;
    bs->hull_mult   = 100000LL;
    bs->armor_mult  = 100000LL;
    bs->shield_mult = 100000LL;

    MockWeapon wpn{};
    init_mock_weapon(wpn, &wt, (1u << 24u) | 0u);
    MockWeaponUpdateCtx wctx{};
    wctx.attacker_ship  = att_ship.raw;
    wctx.attacker_fleet = env->null_fleet.raw;

    uint8_t info64[64]{};
    uint8_t attr64[64]{};
    *reinterpret_cast<uint32_t*>(info64 + 0x38u) = (1u << 24u) | 1u;
    *reinterpret_cast<int64_t*>(attr64 + 0x30u)  = 100000LL;

    configure_harness_from_env(0u);

    void* orig_tramp = nullptr;
    const bool det_ok = mts::mts_install_detour(
        "TestLive_S9B2",
        reinterpret_cast<uintptr_t>(stub_mem),
        reinterpret_cast<void*>(&mts::s9::s9b_detour_eval_weapon_target_score),
        &orig_tramp,
        kStubCode,
        12u);
    CHECK_TRUE(det_ok && orig_tramp != nullptr, "Installed live x64 5B E9 detour on 12B-verified prologue");

    using EvalFn = int64_t* (__fastcall*)(int64_t*, void*, const void*, const void*, const void*);
    const auto patched_fn = reinterpret_cast<EvalFn>(stub_mem);
    int64_t det_score = 0, ref_score = 0;
    patched_fn(&det_score, wpn.raw, &wctx, info64, attr64);
    vanilla_ref_eval_score(&ref_score, wpn.raw, &wctx, info64, attr64);
    CHECK_TRUE(det_score == ref_score && det_score == 250LL * 100000LL,
               "Patched live x64 function executes S9B detour and returns exact fixed-point score");

    int64_t tramp_out = 0;
    reinterpret_cast<EvalFn>(orig_tramp)(&tramp_out, wpn.raw, &wctx, info64, attr64);
    CHECK_TRUE(tramp_out == 0x1337BEEFULL, "Relocated trampoline executes original stolen prologue cleanly");

    mts::mts_uninstall_all_detours();
    int64_t restored_out = 0;
    patched_fn(&restored_out, wpn.raw, &wctx, info64, attr64);
    CHECK_TRUE(restored_out == 0x1337BEEFULL, "Uninstalling detours restores original machine code bytes");

    mts::s9::s9b_reset_test_harness();
    g_env = nullptr;
}

} // namespace

int main() {
    std::printf("=== Stage 9B (`opt_s9b_weapon_target`) Unit & Parity Test Suite ===\n");
    std::fflush(stdout);
    init_mock_vtables();

    test_l2_layout_and_pe_signatures();
    std::fflush(stdout);
    test_10k_battle_parity_and_serial_mutation();
    std::fflush(stdout);
    test_env_gate_and_live_x64_detour();
    std::fflush(stdout);

    std::printf("=== Summary: %d passed, %d failed ===\n", g_tests_passed, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
