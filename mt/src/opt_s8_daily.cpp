#include "opt_s8_daily.h"

#include "opt_s8a_popmod_lazy.h"
#include "opt_s8b_fleet_serial.h"
#include "opt_s8c_pop_daily.h"
#include "opt_s8d_storm_vis.h"

#include <cstdio>

namespace mts {

namespace {

struct S8DailyUmbrellaState {
    bool            enabled   = false;
    bool            installed = false;
    OptModuleResult res_s8a{};
    OptModuleResult res_s8b{};
    OptModuleResult res_s8c{};
    OptModuleResult res_s8d{};
};

S8DailyUmbrellaState g_s8_state{};

void append_sub_json(
    char*       buf,
    size_t      buf_cap,
    size_t*     pos,
    const char* key,
    void        (*fn)(char*, size_t, size_t*),
    bool        trailing_comma)
{
    if (!buf || !pos || *pos + 1 >= buf_cap) {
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

OptModuleResult init_opt_s8_daily(const MtContext& ctx) {
    OptModuleResult out{};
    out.name = "s8_daily";

    g_s8_state = {};
    const bool master_on = mts_env_bool(L"MTS_OPT_S8_DAILY", false);
    if (!master_on) {
        std::snprintf(out.summary, sizeof(out.summary), "disabled (MTS_OPT_S8_DAILY=0)");
        return out;
    }

    out.enabled        = true;
    g_s8_state.enabled = true;

    g_s8_state.res_s8a = s8::init_s8a_popmod_lazy(ctx);
    g_s8_state.res_s8b = s8::init_s8b_fleet_serial(ctx);
    g_s8_state.res_s8c = s8::init_s8c_pop_daily(ctx);
    g_s8_state.res_s8d = s8::init_s8d_storm_vis(ctx);

    if (ctx.log_fn) {
        const OptModuleResult* subs[4] = {
            &g_s8_state.res_s8a,
            &g_s8_state.res_s8b,
            &g_s8_state.res_s8c,
            &g_s8_state.res_s8d,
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
        g_s8_state.res_s8a.hooks_ok +
        g_s8_state.res_s8b.hooks_ok +
        g_s8_state.res_s8c.hooks_ok +
        g_s8_state.res_s8d.hooks_ok;

    out.hooks_failed =
        g_s8_state.res_s8a.hooks_failed +
        g_s8_state.res_s8b.hooks_failed +
        g_s8_state.res_s8c.hooks_failed +
        g_s8_state.res_s8d.hooks_failed;

    out.installed        = (out.hooks_ok > 0u && out.hooks_failed == 0u);
    g_s8_state.installed = out.installed;

    std::snprintf(
        out.summary,
        sizeof(out.summary),
        "s8a=%u/%u s8b=%u/%u s8c=%u/%u s8d=%u/%u",
        g_s8_state.res_s8a.hooks_ok,
        g_s8_state.res_s8a.hooks_ok + g_s8_state.res_s8a.hooks_failed,
        g_s8_state.res_s8b.hooks_ok,
        g_s8_state.res_s8b.hooks_ok + g_s8_state.res_s8b.hooks_failed,
        g_s8_state.res_s8c.hooks_ok,
        g_s8_state.res_s8c.hooks_ok + g_s8_state.res_s8c.hooks_failed,
        g_s8_state.res_s8d.hooks_ok,
        g_s8_state.res_s8d.hooks_ok + g_s8_state.res_s8d.hooks_failed);

    return out;
}

void shutdown_opt_s8_daily(bool process_terminating) {
    if (!g_s8_state.enabled) {
        return;
    }
    s8::shutdown_s8d_storm_vis(process_terminating);
    s8::shutdown_s8c_pop_daily(process_terminating);
    s8::shutdown_s8b_fleet_serial(process_terminating);
    s8::shutdown_s8a_popmod_lazy(process_terminating);
    g_s8_state.enabled   = false;
    g_s8_state.installed = false;
}

void append_opt_s8_daily_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!buf || !pos || *pos + 1 >= buf_cap) {
        return;
    }
    if (!g_s8_state.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    const uint32_t hooks_ok =
        g_s8_state.res_s8a.hooks_ok +
        g_s8_state.res_s8b.hooks_ok +
        g_s8_state.res_s8c.hooks_ok +
        g_s8_state.res_s8d.hooks_ok;
    const uint32_t hooks_failed =
        g_s8_state.res_s8a.hooks_failed +
        g_s8_state.res_s8b.hooks_failed +
        g_s8_state.res_s8c.hooks_failed +
        g_s8_state.res_s8d.hooks_failed;

    mts_json_appendf(
        buf,
        buf_cap,
        pos,
        "{\"enabled\": true, \"installed\": %s, \"hooks_ok\": %u, \"hooks_failed\": %u, ",
        g_s8_state.installed ? "true" : "false",
        hooks_ok,
        hooks_failed);
    append_sub_json(buf, buf_cap, pos, "s8a_popmod_lazy",  &s8::append_s8a_popmod_lazy_json,  true);
    append_sub_json(buf, buf_cap, pos, "s8b_fleet_serial", &s8::append_s8b_fleet_serial_json, true);
    append_sub_json(buf, buf_cap, pos, "s8c_pop_daily",    &s8::append_s8c_pop_daily_json,    true);
    append_sub_json(buf, buf_cap, pos, "s8d_storm_vis",    &s8::append_s8d_storm_vis_json,    false);
    mts_json_appendf(buf, buf_cap, pos, "}");
}

} // namespace mts
