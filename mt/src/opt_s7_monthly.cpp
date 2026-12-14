#include "opt_s7_monthly.h"

#include "opt_s7m_army.h"
#include "opt_s7m_border.h"
#include "opt_s7m_colony.h"
#include "opt_s7m_species_ethic.h"

#include <cstdio>

namespace mts {

namespace {

struct S7MonthlyUmbrellaState {
    bool            enabled       = false;
    bool            installed     = false;
    OptModuleResult res_species{};
    OptModuleResult res_army{};
    OptModuleResult res_colony{};
    OptModuleResult res_border{};
};

S7MonthlyUmbrellaState g_s7m_state{};

} // namespace

OptModuleResult init_opt_s7_monthly(const MtContext& ctx) {
    OptModuleResult out{};
    out.name = "s7_monthly";

    g_s7m_state = {};
    const bool master_on = mts_env_bool(L"MTS_OPT_S7_MONTHLY", false);
    if (!master_on) {
        std::snprintf(out.summary, sizeof(out.summary), "disabled (MTS_OPT_S7_MONTHLY=0)");
        return out;
    }

    out.enabled         = true;
    g_s7m_state.enabled = true;

    g_s7m_state.res_species = s7m::init_s7m_species_ethic(ctx);
    g_s7m_state.res_army    = s7m::init_s7m_army(ctx);
    g_s7m_state.res_colony  = s7m::init_s7m_colony(ctx);
    g_s7m_state.res_border  = s7m::init_s7m_border(ctx);

    if (ctx.log_fn) {
        const OptModuleResult* subs[4] = {
            &g_s7m_state.res_species,
            &g_s7m_state.res_army,
            &g_s7m_state.res_colony,
            &g_s7m_state.res_border,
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
        g_s7m_state.res_species.hooks_ok +
        g_s7m_state.res_army.hooks_ok +
        g_s7m_state.res_colony.hooks_ok +
        g_s7m_state.res_border.hooks_ok;

    out.hooks_failed =
        g_s7m_state.res_species.hooks_failed +
        g_s7m_state.res_army.hooks_failed +
        g_s7m_state.res_colony.hooks_failed +
        g_s7m_state.res_border.hooks_failed;

    out.installed         = (out.hooks_ok > 0u && out.hooks_failed == 0u);
    g_s7m_state.installed = out.installed;

    std::snprintf(
        out.summary,
        sizeof(out.summary),
        "species=%u/%u army=%u/%u colony=%u/%u border=%u/%u",
        g_s7m_state.res_species.hooks_ok,
        g_s7m_state.res_species.hooks_ok + g_s7m_state.res_species.hooks_failed,
        g_s7m_state.res_army.hooks_ok,
        g_s7m_state.res_army.hooks_ok + g_s7m_state.res_army.hooks_failed,
        g_s7m_state.res_colony.hooks_ok,
        g_s7m_state.res_colony.hooks_ok + g_s7m_state.res_colony.hooks_failed,
        g_s7m_state.res_border.hooks_ok,
        g_s7m_state.res_border.hooks_ok + g_s7m_state.res_border.hooks_failed);

    return out;
}

void shutdown_opt_s7_monthly(bool process_terminating) {
    if (!g_s7m_state.enabled) {
        return;
    }
    s7m::shutdown_s7m_border(process_terminating);
    s7m::shutdown_s7m_colony(process_terminating);
    s7m::shutdown_s7m_army(process_terminating);
    s7m::shutdown_s7m_species_ethic(process_terminating);
    g_s7m_state.enabled   = false;
    g_s7m_state.installed = false;
}

void append_opt_s7_monthly_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_s7m_state.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    const uint32_t hooks_ok =
        g_s7m_state.res_species.hooks_ok +
        g_s7m_state.res_army.hooks_ok +
        g_s7m_state.res_colony.hooks_ok +
        g_s7m_state.res_border.hooks_ok;
    const uint32_t hooks_failed =
        g_s7m_state.res_species.hooks_failed +
        g_s7m_state.res_army.hooks_failed +
        g_s7m_state.res_colony.hooks_failed +
        g_s7m_state.res_border.hooks_failed;

    mts_json_appendf(
        buf,
        buf_cap,
        pos,
        "{\"enabled\": true, \"installed\": %s, \"hooks_ok\": %u, \"hooks_failed\": %u, ",
        g_s7m_state.installed ? "true" : "false",
        hooks_ok,
        hooks_failed);
    s7m::append_s7m_species_ethic_json(buf, buf_cap, pos);
    mts_json_appendf(buf, buf_cap, pos, ", ");
    s7m::append_s7m_army_json(buf, buf_cap, pos);
    mts_json_appendf(buf, buf_cap, pos, ", \"colony\": ");
    s7m::append_s7m_colony_json(buf, buf_cap, pos);
    mts_json_appendf(buf, buf_cap, pos, ", \"border\": ");
    s7m::append_s7m_border_json(buf, buf_cap, pos);
    mts_json_appendf(buf, buf_cap, pos, "}");
}

} // namespace mts
