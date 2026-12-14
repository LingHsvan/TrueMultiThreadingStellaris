#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s9_combat.h"

#if defined(__has_include)
#  if __has_include("opt_s9a_phase4_fleet.h")
#    include "opt_s9a_phase4_fleet.h"
#  else
namespace mts::s9 {
OptModuleResult init_s9a_phase4_fleet(const MtContext& ctx);
void            shutdown_s9a_phase4_fleet(bool process_terminating);
void            append_s9a_phase4_fleet_json(char* buf, size_t buf_cap, size_t* pos);
} // namespace mts::s9
#  endif
#  if __has_include("opt_s9b_weapon_target.h")
#    include "opt_s9b_weapon_target.h"
#  else
namespace mts::s9 {
OptModuleResult init_s9b_weapon_target(const MtContext& ctx);
void            shutdown_s9b_weapon_target(bool process_terminating);
void            append_s9b_weapon_target_json(char* buf, size_t buf_cap, size_t* pos);
} // namespace mts::s9
#  endif
#  if __has_include("opt_s9c_ship_dmgmath.h")
#    include "opt_s9c_ship_dmgmath.h"
#  else
namespace mts::s9 {
OptModuleResult init_s9c_ship_dmgmath(const MtContext& ctx);
void            shutdown_s9c_ship_dmgmath(bool process_terminating);
void            append_s9c_ship_dmgmath_json(char* buf, size_t buf_cap, size_t* pos);
} // namespace mts::s9
#  endif
#  if __has_include("opt_s9d_sys3d_render.h")
#    include "opt_s9d_sys3d_render.h"
#  else
namespace mts::s9 {
OptModuleResult init_s9d_sys3d_render(const MtContext& ctx);
void            shutdown_s9d_sys3d_render(bool process_terminating);
void            append_s9d_sys3d_render_json(char* buf, size_t buf_cap, size_t* pos);
bool            s9d_should_allow_midtick_render() noexcept;
} // namespace mts::s9
#  endif
#else
namespace mts::s9 {
OptModuleResult init_s9a_phase4_fleet(const MtContext& ctx);
void            shutdown_s9a_phase4_fleet(bool process_terminating);
void            append_s9a_phase4_fleet_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_s9b_weapon_target(const MtContext& ctx);
void            shutdown_s9b_weapon_target(bool process_terminating);
void            append_s9b_weapon_target_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_s9c_ship_dmgmath(const MtContext& ctx);
void            shutdown_s9c_ship_dmgmath(bool process_terminating);
void            append_s9c_ship_dmgmath_json(char* buf, size_t buf_cap, size_t* pos);

OptModuleResult init_s9d_sys3d_render(const MtContext& ctx);
void            shutdown_s9d_sys3d_render(bool process_terminating);
void            append_s9d_sys3d_render_json(char* buf, size_t buf_cap, size_t* pos);
bool            s9d_should_allow_midtick_render() noexcept;
} // namespace mts::s9
#endif

#include <atomic>
#include <cstdio>

namespace mts {

namespace {

struct S9CombatUmbrellaState {
    bool            enabled   = false;
    bool            installed = false;
    OptModuleResult res_s9a{};
    OptModuleResult res_s9b{};
    OptModuleResult res_s9c{};
    OptModuleResult res_s9d{};
};

S9CombatUmbrellaState g_s9_state{};
std::atomic<bool>     g_s9d_midtick_gate_active{ false };

void append_sub_json(
    char*       buf,
    size_t      buf_cap,
    size_t*     pos,
    const char* key,
    void        (*fn)(char*, size_t, size_t*),
    bool        trailing_comma)
{
    if (!buf || !pos || buf_cap <= 1u || *pos >= buf_cap - 1u) {
        return;
    }
    mts_json_appendf(buf, buf_cap, pos, "\"%s\": ", key);
    const size_t before = *pos;
    if (fn) {
        fn(buf, buf_cap, pos);
    }
    if (*pos == before) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
    }
    if (trailing_comma) {
        mts_json_appendf(buf, buf_cap, pos, ", ");
    }
}

} // namespace

OptModuleResult init_opt_s9_combat(const MtContext& ctx) {
    OptModuleResult out{};
    out.name = "s9_combat";

    mts_set_midtick_s9_pregate(nullptr);
    g_s9d_midtick_gate_active.store(false, std::memory_order_release);
    g_s9_state = {};

    const bool master_on = mts_env_bool(L"MTS_OPT_S9_COMBAT", false);
    if (!master_on) {
        std::snprintf(out.summary, sizeof(out.summary), "disabled (MTS_OPT_S9_COMBAT=0)");
        return out;
    }

    out.enabled        = true;
    g_s9_state.enabled = true;

    g_s9_state.res_s9a = s9::init_s9a_phase4_fleet(ctx);
    g_s9_state.res_s9b = s9::init_s9b_weapon_target(ctx);
    g_s9_state.res_s9c = s9::init_s9c_ship_dmgmath(ctx);
    g_s9_state.res_s9d = s9::init_s9d_sys3d_render(ctx);

    if (ctx.log_fn) {
        const OptModuleResult* subs[4] = {
            &g_s9_state.res_s9a,
            &g_s9_state.res_s9b,
            &g_s9_state.res_s9c,
            &g_s9_state.res_s9d,
        };
        for (const OptModuleResult* r : subs) {
            if (r->hooks_failed > 0u) {
                ctx.log_fn(
                    "OPT SUBMODULE %-18s enabled=%d installed=%d hooks_ok=%u hooks_failed=%u | %s",
                    r->name ? r->name : "unnamed",
                    r->enabled ? 1 : 0,
                    r->installed ? 1 : 0,
                    r->hooks_ok,
                    r->hooks_failed,
                    r->summary[0] ? r->summary : "(none)");
            }
        }
    }

    out.hooks_ok =
        g_s9_state.res_s9a.hooks_ok +
        g_s9_state.res_s9b.hooks_ok +
        g_s9_state.res_s9c.hooks_ok +
        g_s9_state.res_s9d.hooks_ok;

    out.hooks_failed =
        g_s9_state.res_s9a.hooks_failed +
        g_s9_state.res_s9b.hooks_failed +
        g_s9_state.res_s9c.hooks_failed +
        g_s9_state.res_s9d.hooks_failed;

    out.installed        = (out.hooks_ok > 0u && out.hooks_failed == 0u);
    g_s9_state.installed = out.installed;

    const bool gate_on = g_s9_state.enabled && g_s9_state.res_s9d.enabled;
    g_s9d_midtick_gate_active.store(gate_on, std::memory_order_release);
    if (gate_on) {
        mts_set_midtick_s9_pregate(&opt_s9_should_allow_midtick_render);
    }

    std::snprintf(
        out.summary,
        sizeof(out.summary),
        "s9a=%u/%u s9b=%u/%u s9c=%u/%u s9d=%u/%u",
        g_s9_state.res_s9a.hooks_ok,
        g_s9_state.res_s9a.hooks_ok + g_s9_state.res_s9a.hooks_failed,
        g_s9_state.res_s9b.hooks_ok,
        g_s9_state.res_s9b.hooks_ok + g_s9_state.res_s9b.hooks_failed,
        g_s9_state.res_s9c.hooks_ok,
        g_s9_state.res_s9c.hooks_ok + g_s9_state.res_s9c.hooks_failed,
        g_s9_state.res_s9d.hooks_ok,
        g_s9_state.res_s9d.hooks_ok + g_s9_state.res_s9d.hooks_failed);

    return out;
}

void shutdown_opt_s9_combat(bool process_terminating) {
    if (!g_s9_state.enabled) {
        return;
    }
    mts_set_midtick_s9_pregate(nullptr);
    g_s9d_midtick_gate_active.store(false, std::memory_order_release);
    s9::shutdown_s9d_sys3d_render(process_terminating);
    s9::shutdown_s9c_ship_dmgmath(process_terminating);
    s9::shutdown_s9b_weapon_target(process_terminating);
    s9::shutdown_s9a_phase4_fleet(process_terminating);
    g_s9_state.enabled         = false;
    g_s9_state.installed       = false;
    g_s9_state.res_s9d.enabled = false;
}

void append_opt_s9_combat_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!buf || !pos || buf_cap <= 1u || *pos >= buf_cap - 1u) {
        return;
    }
    if (!g_s9_state.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    const uint32_t hooks_ok =
        g_s9_state.res_s9a.hooks_ok +
        g_s9_state.res_s9b.hooks_ok +
        g_s9_state.res_s9c.hooks_ok +
        g_s9_state.res_s9d.hooks_ok;
    const uint32_t hooks_failed =
        g_s9_state.res_s9a.hooks_failed +
        g_s9_state.res_s9b.hooks_failed +
        g_s9_state.res_s9c.hooks_failed +
        g_s9_state.res_s9d.hooks_failed;

    mts_json_appendf(
        buf,
        buf_cap,
        pos,
        "{\"enabled\": true, \"installed\": %s, \"hooks_ok\": %u, \"hooks_failed\": %u, ",
        g_s9_state.installed ? "true" : "false",
        hooks_ok,
        hooks_failed);
    append_sub_json(buf, buf_cap, pos, "s9a", &s9::append_s9a_phase4_fleet_json,  true);
    append_sub_json(buf, buf_cap, pos, "s9b", &s9::append_s9b_weapon_target_json, true);
    append_sub_json(buf, buf_cap, pos, "s9c", &s9::append_s9c_ship_dmgmath_json,  true);
    append_sub_json(buf, buf_cap, pos, "s9d", &s9::append_s9d_sys3d_render_json,  false);
    mts_json_appendf(buf, buf_cap, pos, "}");
}

bool opt_s9_should_allow_midtick_render() noexcept {
    if (!g_s9d_midtick_gate_active.load(std::memory_order_acquire)) {
        return true;
    }
    return s9::s9d_should_allow_midtick_render();
}

} // namespace mts
