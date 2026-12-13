#include "v314_dispatch.h"
#include "../mem_diag.h"
#ifdef MTS_ENABLE_V314_ALLOCATOR
#include "opt_v314_allocator.h"
#endif

#include <cstdio>
#include <iterator>

namespace mts::v314 {

namespace {

// All 23 verified Stellaris Circinus v3.14.1592653 (b9c5) profiling targets.
// 5 high-frequency per-entity inner hooks carry kHookFlagInner so MTS_SKIP_INNER_HOOKS=1
// leaves 18 outer stage hooks (<0.2% overhead).
constexpr HookSpec kStellarisHooksV314[] = {
    // Top-level simulation loop
    { "AdvanceTick",                  0x00165e10, mts::kHookFlagAdvanceTick,     {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55}, 12 },
    { "MicroUpdate",                  0x001671a0, mts::kHookFlagNone,            {0x40,0x53,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },
    { "UpdateAI",                     0x00176ef0, mts::kHookFlagNone,            {0x48,0x89,0x4c,0x24,0x08,0x55,0x53,0x56,0x57,0x41,0x54,0x41}, 12 },
    { "DailyUpdate",                  0x0016ffa0, mts::kHookFlagNone,            {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },
    { "MonthlyUpdate",                0x00174630, mts::kHookFlagMonthlyUpdate,   {0x40,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57}, 12 },
    { "YearlyUpdate",                 0x00175560, mts::kHookFlagNone,            {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },

    // Core & v3.14-exclusive sub-stages
    { "CPop::DailyUpdate",            0x004cec10, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x18,0x48,0x89}, 12 },
    { "CTradeRouteManager::Update",   0x01369050, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x08,0x55,0x56,0x57,0x41,0x56,0x41,0x57}, 12 },
    { "CEconomicUnitManager::Update", 0x0130c950, mts::kHookFlagNone,            {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },
    { "CModifierNodeManager::Update", 0x0019c3d0, mts::kHookFlagInner,           {0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x74,0x24,0x20,0x88,0x54}, 12 },
    { "CAICountry::UpdateParallel",   0x00904080, mts::kHookFlagNone,            {0x40,0x53,0x48,0x83,0xec,0x20,0x48,0x8b,0xd9,0xe8,0xf2,0xfb}, 12 },
    { "CCountry::MonthlyUpdate",      0x00518b60, mts::kHookFlagNone,            {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },
    { "CCombatSerial",                0x00b396a0, mts::kHookFlagInner,           {0x48,0x8b,0xc4,0x57,0x48,0x81,0xec,0x90,0x00,0x00,0x00,0x80}, 12 },
    { "ShipMicroSerial",              0x00a5f260, mts::kHookFlagInner,           {0x40,0x53,0x48,0x83,0xec,0x40,0x48,0x8b,0x15,0xfb,0x25,0x1b}, 12 },
    { "CMissile::MicroUpdateSerial",  0x0062d100, mts::kHookFlagInner,           {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },
    { "ShipDailyRegen",               0x00a58da0, mts::kHookFlagInner,           {0x40,0x57,0x48,0x83,0xec,0x20,0x8b,0x41,0x48,0x48,0x8b,0xf9}, 12 },
    { "CloakDetect",                  0x005130c0, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x54,0x24,0x10,0x57,0x48}, 12 },
    { "COnAction::Fire",              0x00365120, mts::kHookFlagNone,            {0x40,0x55,0x41,0x54,0x41,0x56,0x48,0x83,0xec,0x40,0x80,0x3d}, 12 },
    { "WaitGroup::Wait",              0x017743f0, mts::kHookFlagNone,            {0x40,0x53,0x48,0x83,0xec,0x20,0x8b,0x01,0x48,0x8b,0xd9,0x85}, 12 },
    { "MidTickRender",                0x00161a20, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x18,0x48,0x89}, 12 },
    { "PathfindGeneral",              0x00abebb0, mts::kHookFlagNone,            {0x48,0x89,0x54,0x24,0x10,0x48,0x89,0x4c,0x24,0x08,0x55,0x53}, 12 },
    { "PathfindFleet",                0x00b51150, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89}, 12 },
    { "SubmitBatchTask",              0x01773760, mts::kHookFlagSubmitBatchTask, {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x48,0x89}, 12 },
};

#if defined(MTS_ENABLE_V314_ALLOCATOR)  || defined(MTS_ENABLE_V314_FASTMATH)  || \
    defined(MTS_ENABLE_V314_DISTMATRIX) || defined(MTS_ENABLE_V314_SCHEDULER) || \
    defined(MTS_ENABLE_V314_AI)         || defined(MTS_ENABLE_V314_DAILY)     || \
    defined(MTS_ENABLE_V314_MICRO)      || defined(MTS_ENABLE_V314_POPS_TRADE)|| \
    defined(MTS_ENABLE_V314_S6_RENDER)
static void log_opt_result_v314(const OptModuleResult& r) {
    mts::probe_logf("OPT MODULE %-12s enabled=%d installed=%d hooks_ok=%u hooks_failed=%u | %s",
                    r.name ? r.name : "unnamed",
                    r.enabled ? 1 : 0,
                    r.installed ? 1 : 0,
                    r.hooks_ok,
                    r.hooks_failed,
                    r.summary[0] ? r.summary : "(none)");
}
#endif

static void append_module_entry(
    char* buf, size_t buf_cap, size_t* pos,
    const char* key,
    void (*fn)(char*, size_t, size_t*),
    bool trailing_comma)
{
    mts::mts_json_appendf(buf, buf_cap, pos, "\n    \"%s\": ", key);
    size_t before = *pos;
    if (fn) {
        fn(buf, buf_cap, pos);
    }
    if (*pos == before) {
        mts::mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
    }
    if (trailing_comma) {
        mts::mts_json_appendf(buf, buf_cap, pos, ",");
    }
}

static void emit_v314_opt_modules_json(char* buf, size_t buf_cap, size_t* pos) {
    mts::mts_json_appendf(buf, buf_cap, pos, "{");
#ifdef MTS_ENABLE_V314_DISTMATRIX
    append_module_entry(buf, buf_cap, pos, "distmatrix", &mts::v314::append_opt_distmatrix_json, true);
#else
    append_module_entry(buf, buf_cap, pos, "distmatrix", nullptr,                                true);
#endif
#ifdef MTS_ENABLE_V314_ALLOCATOR
    append_module_entry(buf, buf_cap, pos, "allocator",  &mts::v314::append_opt_allocator_json,  true);
#else
    append_module_entry(buf, buf_cap, pos, "allocator",  nullptr,                                true);
#endif
#ifdef MTS_ENABLE_V314_SCHEDULER
    append_module_entry(buf, buf_cap, pos, "scheduler",  &mts::v314::append_opt_scheduler_json,  true);
#else
    append_module_entry(buf, buf_cap, pos, "scheduler",  nullptr,                                true);
#endif
#ifdef MTS_ENABLE_V314_FASTMATH
    append_module_entry(buf, buf_cap, pos, "fastmath",   &mts::v314::append_opt_fastmath_json,   true);
#else
    append_module_entry(buf, buf_cap, pos, "fastmath",   nullptr,                                true);
#endif
#ifdef MTS_ENABLE_V314_AI
    append_module_entry(buf, buf_cap, pos, "ai",         &mts::v314::append_opt_ai_json,         true);
#else
    append_module_entry(buf, buf_cap, pos, "ai",         nullptr,                                true);
#endif
#ifdef MTS_ENABLE_V314_DAILY
    append_module_entry(buf, buf_cap, pos, "daily",      &mts::v314::append_opt_daily_json,      true);
#else
    append_module_entry(buf, buf_cap, pos, "daily",      nullptr,                                true);
#endif
#ifdef MTS_ENABLE_V314_MICRO
    append_module_entry(buf, buf_cap, pos, "micro",      &mts::v314::append_opt_micro_json,      true);
#else
    append_module_entry(buf, buf_cap, pos, "micro",      nullptr,                                true);
#endif
#ifdef MTS_ENABLE_V314_POPS_TRADE
    append_module_entry(buf, buf_cap, pos, "pops_trade", &mts::v314::append_opt_pops_trade_json, true);
#else
    append_module_entry(buf, buf_cap, pos, "pops_trade", nullptr,                                true);
#endif
#ifdef MTS_ENABLE_V314_S6_RENDER
    append_module_entry(buf, buf_cap, pos, "s6_render",  &mts::v314::append_opt_s6_render_json,  false);
#else
    append_module_entry(buf, buf_cap, pos, "s6_render",  nullptr,                                false);
#endif
    mts::mts_json_appendf(buf, buf_cap, pos, "\n  }");
}

static void format_v314_mem_module_summary(char* buf, size_t cap) noexcept {
    if (!buf || cap == 0) return;
#ifdef MTS_ENABLE_V314_ALLOCATOR
    const mts::v314::AllocatorStatsSnapshot al = mts::v314::get_opt_allocator_stats();
    std::snprintf(
        buf,
        cap,
        "| v314_alloc=%s(eager=%d,decommit=%d,arena=%ldMB,allocs=%llu,frees=%llu) low_mem=%d",
        al.installed ? "on" : "off",
        al.eager_commit ? 1 : 0,
        al.purge_decommits ? 1 : 0,
        al.arena_reserve_mb,
        static_cast<unsigned long long>(al.mi_allocs),
        static_cast<unsigned long long>(al.mi_frees),
        mts::mts_is_low_mem_mode_explicit() ? 1 : 0);
#else
    std::snprintf(buf, cap, "| v314_alloc=disabled");
#endif
}

} // namespace

const HookSpec* get_probe_hooks(size_t* out_count) noexcept {
    if (out_count) {
        *out_count = _countof(kStellarisHooksV314);
    }
    return kStellarisHooksV314;
}

void init_all(const MtContext& ctx, const ProbeConfig& cfg) {
    // 1. Install v3.14 optimization modules in safe dependency order:
    //    allocator -> distmatrix -> scheduler -> fastmath -> ai -> daily -> micro -> pops_trade -> s6_render
#ifdef MTS_ENABLE_V314_ALLOCATOR
    log_opt_result_v314(mts::v314::init_opt_allocator(ctx));
#endif
#ifdef MTS_ENABLE_V314_DISTMATRIX
    log_opt_result_v314(mts::v314::init_opt_distmatrix(ctx));
#endif
#ifdef MTS_ENABLE_V314_SCHEDULER
    log_opt_result_v314(mts::v314::init_opt_scheduler(ctx));
#endif
#ifdef MTS_ENABLE_V314_FASTMATH
    log_opt_result_v314(mts::v314::init_opt_fastmath(ctx));
#endif
#ifdef MTS_ENABLE_V314_AI
    log_opt_result_v314(mts::v314::init_opt_ai(ctx));
#endif
#ifdef MTS_ENABLE_V314_DAILY
    log_opt_result_v314(mts::v314::init_opt_daily(ctx));
#endif
#ifdef MTS_ENABLE_V314_MICRO
    log_opt_result_v314(mts::v314::init_opt_micro(ctx));
#endif
#ifdef MTS_ENABLE_V314_POPS_TRADE
    log_opt_result_v314(mts::v314::init_opt_pops_trade(ctx));
#endif
#ifdef MTS_ENABLE_V314_S6_RENDER
    log_opt_result_v314(mts::v314::init_opt_s6_render(ctx));
#endif

    // 2. Install v3.14 probe timing hooks (after opt modules so double-hook protection is automatic)
    mts::probe_set_opt_modules_json_cb(&emit_v314_opt_modules_json);
#ifdef MTS_ENABLE_V314_ALLOCATOR
    if (mts::v314::get_opt_allocator_stats().installed) {
        mts::mem_diag_set_purge_cb(&mts::v314::opt_allocator_force_purge);
    }
#endif
    mts::mem_diag_init(ctx.dll_module, &mts::probe_logf, &format_v314_mem_module_summary);

    if (cfg.enable_profiling || cfg.stop_after_bench) {
        const bool wakefix_on = mts::mts_env_bool(L"MTS_OPT_WAKEFIX", false);
        const size_t count = cfg.enable_profiling ? _countof(kStellarisHooksV314) : 1; // AdvanceTick only if stop-only

        for (size_t i = 0; i < count; ++i) {
            const auto& h = kStellarisHooksV314[i];
            if (wakefix_on && (h.flags & mts::kHookFlagSubmitBatchTask)) {
                mts::probe_logf("HOOK SKIP [  ] %-30s RVA=0x%08x reason=deferred_to_opt_wakefix",
                                h.name, h.rva);
                continue;
            }
            mts::HookStatus st = mts::HookStatus::Ok;
            mts::probe_register_and_install_hook(
                h.name,
                h.rva,
                cfg.exe_base + h.rva,
                h.flags,
                h.expected_sig,
                h.expected_sig_len,
                &st);
        }

        if (cfg.enable_profiling) {
            mts::probe_flush_json("init", true);
            mts::probe_start_flush_thread();
        }
    }
    (void)ctx;
}

void shutdown_all(bool process_terminating) {
    mts::mem_diag_shutdown();
    // Flush final probe JSON BEFORE tearing down opt modules so JSON captures final opt stats
    mts::probe_core_shutdown(process_terminating);

#ifdef MTS_ENABLE_V314_S6_RENDER
    mts::v314::shutdown_opt_s6_render(process_terminating);
#endif
#ifdef MTS_ENABLE_V314_POPS_TRADE
    mts::v314::shutdown_opt_pops_trade(process_terminating);
#endif
#ifdef MTS_ENABLE_V314_MICRO
    mts::v314::shutdown_opt_micro(process_terminating);
#endif
#ifdef MTS_ENABLE_V314_DAILY
    mts::v314::shutdown_opt_daily(process_terminating);
#endif
#ifdef MTS_ENABLE_V314_AI
    mts::v314::shutdown_opt_ai(process_terminating);
#endif
#ifdef MTS_ENABLE_V314_FASTMATH
    mts::v314::shutdown_opt_fastmath(process_terminating);
#endif
#ifdef MTS_ENABLE_V314_SCHEDULER
    mts::v314::shutdown_opt_scheduler(process_terminating);
#endif
#ifdef MTS_ENABLE_V314_DISTMATRIX
    mts::v314::shutdown_opt_distmatrix(process_terminating);
#endif
#ifdef MTS_ENABLE_V314_ALLOCATOR
    mts::v314::shutdown_opt_allocator(process_terminating);
#endif
}

} // namespace mts::v314
