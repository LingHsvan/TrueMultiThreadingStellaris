#include "config.h"
#include "hook.h"
#include "mem_diag.h"
#include "mt_module.h"
#include "opt_allocator.h"
#include "opt_scheduler.h"
#include "opt_s7_interior.h"
#include "opt_s7_monthly.h"
#include "opt_s7_popmod.h"
#include "opt_s8_daily.h"
#include "opt_s9_combat.h"
#include "probe.h"
#include "target_detect.h"
#include "v314/v314_dispatch.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <iterator>
#include <windows.h>

namespace {

// All 23 verified Stellaris Corona Borealis v4.6.2 (9281) profiling targets.
// Stage 3A: 5 high-frequency per-entity inner hooks (including ShipDailyRegen 0x00db8920)
// carry kHookFlagInner so MTS_SKIP_INNER_HOOKS=1 leaves 18 outer stage hooks (<0.2% overhead).
constexpr mts::HookSpec kStellarisHooks[] = {
    // Top-level simulation loop
    { "AdvanceTick",                  0x002ee290, mts::kHookFlagAdvanceTick,     {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55}, 12 },
    { "MicroUpdate",                  0x002ef750, mts::kHookFlagNone,            {0x48,0x89,0x4c,0x24,0x08,0x55,0x53,0x56,0x57,0x41,0x54,0x41}, 12 },
    { "UpdateAI",                     0x003015a0, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x08,0x55,0x56,0x57,0x41,0x54,0x41,0x55}, 12 },
    { "DailyUpdate",                  0x002f9ac0, mts::kHookFlagNone,            {0x48,0x89,0x4c,0x24,0x08,0x55,0x53,0x56,0x57,0x41,0x54,0x41}, 12 },
    { "MonthlyUpdate",                0x002fe420, mts::kHookFlagMonthlyUpdate,   {0x40,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57}, 12 },
    { "YearlyUpdate",                 0x002ffd60, mts::kHookFlagNone,            {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },

    // Core sub-stages
    { "NPlanetJobs_Run",              0x00c37d30, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x48,0x89}, 12 },
    { "ColonyMonthlyDemog",           0x00edec10, mts::kHookFlagNone,            {0x48,0x8b,0xc4,0x48,0x89,0x48,0x08,0x55,0x53,0x56,0x57,0x41}, 12 },
    { "CEconomicUnitManager::Update", 0x017d78a0, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89}, 12 },
    { "CModifierNodeManager::Update", 0x002d26e0, mts::kHookFlagInner,           {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x48,0x8b}, 12 },
    { "CAICountry::UpdateParallel",   0x00c9a3a0, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x56,0x41,0x57}, 12 },
    { "CCountry::MonthlyUpdate",      0x007c6230, mts::kHookFlagNone,            {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },
    { "CCombatSerial",                0x00e97860, mts::kHookFlagInner,           {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x18,0x48,0x89}, 12 },
    { "ShipMicroSerial",              0x00dbcd00, mts::kHookFlagInner,           {0x40,0x56,0x41,0x55,0x48,0x83,0xec,0x58,0x48,0x8b,0x15,0x91}, 12 },
    { "CMissile::MicroUpdateSerial",  0x008ebb90, mts::kHookFlagInner,           {0x4c,0x8b,0xdc,0x49,0x89,0x53,0x10,0x55,0x57,0x48,0x83,0xec}, 12 },
    { "ShipDailyRegen",               0x00db8920, mts::kHookFlagInner,           {0x48,0x89,0x5c,0x24,0x10,0x57,0x48,0x83,0xec,0x20,0x48,0x8b}, 12 },
    { "CloakDetect",                  0x007c2070, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x54,0x24,0x10,0x55,0x56}, 12 },
    { "COnAction::Fire",              0x00544ff0, mts::kHookFlagNone,            {0x40,0x55,0x41,0x54,0x41,0x56,0x48,0x83,0xec,0x40,0x80,0x3d}, 12 },
    { "WaitGroup::Wait",              0x01d02d20, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x56,0x57}, 12 },
    { "MidTickRender",                0x002e8420, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x18,0x48,0x89}, 12 },
    { "PathfindGeneral",              0x00f831c0, mts::kHookFlagNone,            {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89}, 12 },
    { "PathfindFleet",                0x00f86a50, mts::kHookFlagNone,            {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89}, 12 },
    { "SubmitBatchTask",              0x0035c6f0, mts::kHookFlagSubmitBatchTask, {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89}, 12 },
};

static bool is_current_exe_stellaris() {
    wchar_t path[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return false;
    const wchar_t* slash = std::wcsrchr(path, L'\\');
    const wchar_t* base  = slash ? (slash + 1) : path;
    return _wcsicmp(base, L"stellaris.exe") == 0;
}

static HMODULE              g_self_module   = nullptr;
static bool                 g_mt_active     = false;
static mts::StellarisTarget g_active_target = mts::StellarisTarget::Unsupported;
static mts::OptModuleResult g_res_allocator{};
static mts::OptModuleResult g_res_distmatrix{};
static mts::OptModuleResult g_res_scheduler{};
static mts::OptModuleResult g_res_ai{};
static mts::OptModuleResult g_res_daily{};
static mts::OptModuleResult g_res_micro{};
static mts::OptModuleResult g_res_s4_daily{};
static mts::OptModuleResult g_res_s4_micro{};
static mts::OptModuleResult g_res_s4_ai{};
static mts::OptModuleResult g_res_s5_daily{};
static mts::OptModuleResult g_res_s6_render{};
static mts::OptModuleResult g_res_s7_monthly{};
static mts::OptModuleResult g_res_s7_interior{};
static mts::OptModuleResult g_res_s7_popmod{};
static mts::OptModuleResult g_res_s8_daily{};
static mts::OptModuleResult g_res_s9_combat{};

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

static void emit_all_opt_modules_json(char* buf, size_t buf_cap, size_t* pos) {
    mts::mts_json_appendf(buf, buf_cap, pos, "{");
    append_module_entry(buf, buf_cap, pos, "distmatrix", &mts::append_opt_distmatrix_json, true);
    append_module_entry(buf, buf_cap, pos, "allocator",  &mts::append_opt_allocator_json,  true);
    append_module_entry(buf, buf_cap, pos, "scheduler",  &mts::append_opt_scheduler_json,  true);
#ifdef MTS_ENABLE_OPT_AI
    append_module_entry(buf, buf_cap, pos, "ai",         &mts::append_opt_ai_json,         true);
#else
    append_module_entry(buf, buf_cap, pos, "ai",         nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_DAILY
    append_module_entry(buf, buf_cap, pos, "daily",      &mts::append_opt_daily_json,      true);
#else
    append_module_entry(buf, buf_cap, pos, "daily",      nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_MICRO
    append_module_entry(buf, buf_cap, pos, "micro",      &mts::append_opt_micro_json,      true);
#else
    append_module_entry(buf, buf_cap, pos, "micro",      nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S4_DAILY
    append_module_entry(buf, buf_cap, pos, "s4_daily",   &mts::append_opt_s4_daily_json,   true);
#else
    append_module_entry(buf, buf_cap, pos, "s4_daily",   nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S4_MICRO
    append_module_entry(buf, buf_cap, pos, "s4_micro",   &mts::append_opt_s4_micro_json,   true);
#else
    append_module_entry(buf, buf_cap, pos, "s4_micro",   nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S4_AI
    append_module_entry(buf, buf_cap, pos, "s4_ai",      &mts::append_opt_s4_ai_json,      true);
#else
    append_module_entry(buf, buf_cap, pos, "s4_ai",      nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S5_DAILY
    append_module_entry(buf, buf_cap, pos, "s5_daily",   &mts::append_opt_s5_daily_json,   true);
#else
    append_module_entry(buf, buf_cap, pos, "s5_daily",   nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S6_RENDER
    append_module_entry(buf, buf_cap, pos, "s6_render",   &mts::append_opt_s6_render_json,  true);
#else
    append_module_entry(buf, buf_cap, pos, "s6_render",   nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S7_MONTHLY
    append_module_entry(buf, buf_cap, pos, "s7_monthly",  g_res_s7_monthly.enabled ? &mts::append_opt_s7_monthly_json : nullptr, true);
#else
    append_module_entry(buf, buf_cap, pos, "s7_monthly",  nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S7_INTERIOR
    append_module_entry(buf, buf_cap, pos, "s7_interior", g_res_s7_interior.enabled ? &mts::append_opt_s7_interior_json : nullptr, true);
#else
    append_module_entry(buf, buf_cap, pos, "s7_interior", nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S7_POPMOD
    append_module_entry(buf, buf_cap, pos, "s7_popmod",   g_res_s7_popmod.enabled ? &mts::append_opt_s7_popmod_json : nullptr, true);
#else
    append_module_entry(buf, buf_cap, pos, "s7_popmod",   nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S8_DAILY
    append_module_entry(buf, buf_cap, pos, "s8_daily",    g_res_s8_daily.enabled ? &mts::append_opt_s8_daily_json : nullptr, true);
#else
    append_module_entry(buf, buf_cap, pos, "s8_daily",    nullptr,                          true);
#endif
#ifdef MTS_ENABLE_OPT_S9_COMBAT
    append_module_entry(buf, buf_cap, pos, "s9_combat",   g_res_s9_combat.enabled ? &mts::append_opt_s9_combat_json : nullptr, false);
#else
    append_module_entry(buf, buf_cap, pos, "s9_combat",   nullptr,                          false);
#endif
    mts::mts_json_appendf(buf, buf_cap, pos, "\n  }");
}

static bool any_opt_feature_requested() {
    return mts::mts_env_bool(L"MTS_OPT_ALLOCATOR", false) ||
           mts::mts_env_bool(L"MTS_OPT_DISTMATRIX", false) ||
           mts::mts_env_bool(L"MTS_OPT_WAKEFIX", false) ||
           mts::mts_env_bool(L"MTS_OPT_TASKSLAB", false) ||
           mts::mts_env_bool(L"MTS_OPT_AFFINITY", false) ||
           mts::mts_env_bool(L"MTS_OPT_ZEN_SPIN", false) ||
           mts::mts_env_bool(L"MTS_OPT_TTAS", false) ||
           mts::mts_env_bool(L"MTS_OPT_AI", false) ||
           mts::mts_env_bool(L"MTS_OPT_DAILY", false) ||
           mts::mts_env_bool(L"MTS_OPT_MICRO", false) ||
           mts::mts_env_bool(L"MTS_OPT_S4_DAILY", false) ||
           mts::mts_env_bool(L"MTS_OPT_S4_MICRO", false) ||
           mts::mts_env_bool(L"MTS_OPT_S4_AI", false) ||
           mts::mts_env_bool(L"MTS_OPT_S5_DAILY", false) ||
           mts::mts_env_bool(L"MTS_OPT_S6_RENDER", false) ||
           mts::mts_env_bool(L"MTS_OPT_S7_MONTHLY", false) ||
           mts::mts_env_bool(L"MTS_OPT_S7_INTERIOR", false) ||
           mts::mts_env_bool(L"MTS_OPT_S7_POPMOD", false) ||
           mts::mts_env_bool(L"MTS_OPT_S8_DAILY", false) ||
           mts::mts_env_bool(L"MTS_OPT_S9_COMBAT", false) ||
           mts::mts_env_bool(L"MTS_OPT_V314_POPS", false) ||
           mts::mts_env_bool(L"MTS_OPT_V314_TRADE", false) ||
           mts::mts_env_bool(L"MTS_MEM_DIAG", false) ||
           mts::mts_env_bool(L"MTS_LOW_MEM_MODE", false) ||
           mts::mts_env_int(L"MTS_RENDER_FAST_HZ", -1) >= 0 ||
           mts::mts_env_int(L"MTS_SMT_THREADS", 0) > 0 ||
           mts::mts_env_int(L"MTS_MIDTICK_RENDER_HZ", -1) >= 0;
}

static void format_v462_mem_module_summary(char* buf, size_t cap) noexcept {
    if (!buf || cap == 0) return;
    const mts::AllocatorStatsSnapshot al = mts::get_opt_allocator_stats();
    const double slab_mb = static_cast<double>(mts::get_opt_scheduler_slab_commit_bytes()) / (1024.0 * 1024.0);
    std::snprintf(
        buf,
        cap,
        "| alloc=%s(eager=%d,decommit=%d,arena=%ldMB,allocs=%llu,frees=%llu) taskslab_commit=%.2fMB low_mem=%d",
        al.installed ? "on" : "off",
        al.eager_commit ? 1 : 0,
        al.purge_decommits ? 1 : 0,
        al.arena_reserve_mb,
        static_cast<unsigned long long>(al.mi_allocs),
        static_cast<unsigned long long>(al.mi_frees),
        slab_mb,
        mts::mts_is_low_mem_mode_explicit() ? 1 : 0);
}

static void log_unsupported_target_passthrough(
    const wchar_t* log_path,
    uint32_t       time_date_stamp,
    uint32_t       size_of_image)
{
    if (!log_path || log_path[0] == L'\0') {
        return;
    }
    char line[384];
    int n = std::snprintf(
        line,
        sizeof(line),
        "[     0.00 ms][tid=%5lu] TARGET: unsupported stellaris.exe (TimeDateStamp=0x%08x SizeOfImage=0x%08x) -> safe pass-through mode (0 hooks installed)\r\n",
        GetCurrentThreadId(),
        time_date_stamp,
        size_of_image);
    if (n <= 0) {
        return;
    }
    HANDLE h = CreateFileW(log_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        const DWORD bytes = static_cast<DWORD>(n < static_cast<int>(sizeof(line)) ? n : static_cast<int>(sizeof(line) - 1));
        WriteFile(h, line, bytes, &written, nullptr);
        CloseHandle(h);
    }
}

static void log_opt_result(const mts::OptModuleResult& r) {
    mts::probe_logf("OPT MODULE %-12s enabled=%d installed=%d hooks_ok=%u hooks_failed=%u | %s",
                    r.name ? r.name : "unnamed",
                    r.enabled ? 1 : 0,
                    r.installed ? 1 : 0,
                    r.hooks_ok,
                    r.hooks_failed,
                    r.summary[0] ? r.summary : "(none)");
}

static void init_for_stellaris(HMODULE dll_mod) {
    HMODULE exe_mod = GetModuleHandleW(nullptr);
    if (!exe_mod) return;

    // 0. Plug-and-play stellaris_mt.ini loader (runs BEFORE any MTS_* env checks or module init).
    //    Strict env-var-wins precedence: existing environment variables are NEVER overwritten.
    const mts::IniLoadResult ini_res = mts::config_load_ini_for_module(dll_mod);

    mts::ProbeConfig cfg{};
    cfg.exe_base         = reinterpret_cast<uintptr_t>(exe_mod);
    cfg.is_stellaris_exe = true;
    cfg.bg_silent        = mts::mts_env_bool(L"MTS_BG_SILENT", false);
    cfg.stop_after_bench = mts::mts_env_bool(L"MTS_STOP_AFTER_BENCH", false);
    cfg.only_perf_run    = mts::mts_env_bool(L"MTS_PROBE_ONLY_PERF_RUN", false);
    cfg.skip_inner_hooks = mts::mts_env_bool(L"MTS_SKIP_INNER_HOOKS", false);

    DWORD out_len = GetEnvironmentVariableW(L"MTS_PROBE_OUT", cfg.out_json_path, MAX_PATH);
    if (out_len > 0 && out_len < MAX_PATH) {
        cfg.enable_profiling = true;
    } else {
        cfg.out_json_path[0] = L'\0';
    }

    // Prefer MTS_PROBE_LOG, fallback to MTS_MT_LOG when running pure optimization without profiling
    DWORD log_len = GetEnvironmentVariableW(L"MTS_PROBE_LOG", cfg.log_path, MAX_PATH);
    if (log_len == 0 || log_len >= MAX_PATH) {
        log_len = GetEnvironmentVariableW(L"MTS_MT_LOG", cfg.log_path, MAX_PATH);
        if (log_len == 0 || log_len >= MAX_PATH) {
            cfg.log_path[0] = L'\0';
        }
    }

    const bool any_opt = any_opt_feature_requested();

    // Zero-overhead pass-through proxy if no MTS_* feature is requested
    if (!cfg.enable_profiling && !cfg.bg_silent && !cfg.stop_after_bench &&
        !any_opt && cfg.log_path[0] == L'\0') {
        return;
    }

    // Hard PE header target gate BEFORE allocating near-exec memory or touching .text
    const mts::TargetBuildInfo target_info = mts::detect_stellaris_target(cfg.exe_base);
    if (target_info.target == mts::StellarisTarget::Unsupported) {
        log_unsupported_target_passthrough(cfg.log_path, target_info.time_date_stamp, target_info.size_of_image);
        return;
    }

    cfg.target_build = target_info.target;
    g_active_target  = target_info.target;
    g_mt_active      = true;

    // 1. Core init: logging, QPC, TLS, CPU topology, hook near-slab
    mts::probe_core_init(cfg);
    mts::probe_logf("TARGET: %s (TimeDateStamp=0x%08x SizeOfImage=0x%08x)",
                    target_info.label,
                    target_info.time_date_stamp,
                    target_info.size_of_image);
    if (ini_res.found) {
        mts::probe_logf("CONFIG: loaded %u keys from %s (skipped_env=%u, dup_overridden=%u, ignored=%u)",
                        ini_res.keys_loaded,
                        ini_res.ini_path_utf8,
                        ini_res.keys_skipped_env,
                        ini_res.duplicate_keys_overridden,
                        ini_res.keys_ignored);
        if (ini_res.keys_skipped_env > 0 && ini_res.skipped_keys_sample[0] != '\0') {
            mts::probe_logf("CONFIG NOTICE: %u INI key(s) overridden by pre-existing process environment variables: [%s]",
                            ini_res.keys_skipped_env,
                            ini_res.skipped_keys_sample);
        }
    } else {
        mts::probe_logf("CONFIG: no stellaris_mt.ini (using env/defaults)");
    }
    mts::mts_set_hook_logger(&mts::probe_logf);
    mts::hook_engine_init(cfg.exe_base);

    const mts::CpuTopologyInfo& topo = mts::probe_get_topology();

    mts::MtContext ctx{};
    ctx.exe_base             = cfg.exe_base;
    ctx.exe_module           = exe_mod;
    ctx.dll_module           = dll_mod;
    ctx.physical_cores       = topo.physical_cores;
    ctx.logical_processors   = topo.logical_processors;
    ctx.l3_group_count       = topo.l3_group_count;
    ctx.is_asymmetric_vcache = topo.is_asymmetric_vcache;
    ctx.vcache_ccd_mask      = topo.vcache_ccd_mask;
    ctx.other_ccd_mask       = topo.other_ccd_mask;
    ctx.is_amd_cpu           = topo.is_amd_cpu;
    ctx.log_fn               = &mts::probe_logf;

    if (cfg.bg_silent) {
        mts::probe_install_bg_silent_guards(exe_mod);
    }

    if (g_active_target == mts::StellarisTarget::V314_B9C5) {
        mts::v314::init_all(ctx, cfg);
        return;
    }

    // 2. Install v4.6.2 optimization modules in strict safe order while main thread is suspended:
    //    allocator -> distmatrix -> scheduler -> Stage 3B (ai -> daily -> micro)
    g_res_allocator = mts::init_opt_allocator(ctx);
    log_opt_result(g_res_allocator);

    g_res_distmatrix = mts::init_opt_distmatrix(ctx);
    log_opt_result(g_res_distmatrix);

    g_res_scheduler = mts::init_opt_scheduler(ctx);
    log_opt_result(g_res_scheduler);

#ifdef MTS_ENABLE_OPT_AI
    g_res_ai = mts::init_opt_ai(ctx);
    log_opt_result(g_res_ai);
#endif

#ifdef MTS_ENABLE_OPT_DAILY
    g_res_daily = mts::init_opt_daily(ctx);
    log_opt_result(g_res_daily);
#endif

#ifdef MTS_ENABLE_OPT_MICRO
    g_res_micro = mts::init_opt_micro(ctx);
    log_opt_result(g_res_micro);
#endif

#ifdef MTS_ENABLE_OPT_S4_DAILY
    g_res_s4_daily = mts::init_opt_s4_daily(ctx);
    log_opt_result(g_res_s4_daily);
#endif

#ifdef MTS_ENABLE_OPT_S4_MICRO
    g_res_s4_micro = mts::init_opt_s4_micro(ctx);
    log_opt_result(g_res_s4_micro);
#endif

#ifdef MTS_ENABLE_OPT_S4_AI
    g_res_s4_ai = mts::init_opt_s4_ai(ctx);
    log_opt_result(g_res_s4_ai);
#endif

#ifdef MTS_ENABLE_OPT_S5_DAILY
    g_res_s5_daily = mts::init_opt_s5_daily(ctx);
    log_opt_result(g_res_s5_daily);
#endif

#ifdef MTS_ENABLE_OPT_S6_RENDER
    g_res_s6_render = mts::init_opt_s6_render(ctx);
    log_opt_result(g_res_s6_render);
#endif

#ifdef MTS_ENABLE_OPT_S7_MONTHLY
    g_res_s7_monthly = mts::init_opt_s7_monthly(ctx);
    log_opt_result(g_res_s7_monthly);
#endif

#ifdef MTS_ENABLE_OPT_S7_INTERIOR
    if (mts::mts_env_bool(L"MTS_OPT_S7_INTERIOR", false)) {
        g_res_s7_interior = mts::init_opt_s7_interior(ctx);
    } else {
        g_res_s7_interior = {};
        g_res_s7_interior.name = "s7_interior";
        std::snprintf(g_res_s7_interior.summary, sizeof(g_res_s7_interior.summary), "disabled (MTS_OPT_S7_INTERIOR=0)");
    }
    log_opt_result(g_res_s7_interior);
#endif

#ifdef MTS_ENABLE_OPT_S7_POPMOD
    if (mts::mts_env_bool(L"MTS_OPT_S7_POPMOD", false)) {
        g_res_s7_popmod = mts::init_opt_s7_popmod(ctx);
    } else {
        g_res_s7_popmod = {};
        g_res_s7_popmod.name = "s7_popmod";
        std::snprintf(g_res_s7_popmod.summary, sizeof(g_res_s7_popmod.summary), "disabled (MTS_OPT_S7_POPMOD=0)");
    }
    log_opt_result(g_res_s7_popmod);
#endif

#ifdef MTS_ENABLE_OPT_S8_DAILY
    g_res_s8_daily = mts::init_opt_s8_daily(ctx);
    log_opt_result(g_res_s8_daily);
#endif

#ifdef MTS_ENABLE_OPT_S9_COMBAT
    g_res_s9_combat = mts::init_opt_s9_combat(ctx);
    log_opt_result(g_res_s9_combat);
#endif

    // 3. Install probe timing hooks (after opt modules so double-hook protection is automatic)
    mts::probe_set_opt_modules_json_cb(&emit_all_opt_modules_json);
    if (g_res_allocator.installed) {
        mts::mem_diag_set_purge_cb(&mts::opt_allocator_force_purge);
    }
    mts::mem_diag_init(dll_mod, &mts::probe_logf, &format_v462_mem_module_summary);

    if (cfg.enable_profiling || cfg.stop_after_bench) {
        const bool wakefix_on = mts::mts_env_bool(L"MTS_OPT_WAKEFIX", false);
        const size_t count = cfg.enable_profiling ? _countof(kStellarisHooks) : 1; // AdvanceTick only if stop-only

        for (size_t i = 0; i < count; ++i) {
            const auto& h = kStellarisHooks[i];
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
}

} // namespace

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call) {
        case DLL_PROCESS_ATTACH:
            g_self_module = hModule;
            DisableThreadLibraryCalls(hModule);
            if (is_current_exe_stellaris()) {
                init_for_stellaris(g_self_module);
            }
            break;

        case DLL_PROCESS_DETACH:
            if (g_mt_active) {
                const bool terminating = (lpReserved != nullptr);
                if (g_active_target == mts::StellarisTarget::V314_B9C5) {
                    mts::v314::shutdown_all(terminating);
                } else {
                    mts::mem_diag_shutdown();
                    // Flush final probe JSON BEFORE tearing down opt modules so JSON captures final opt stats
                    mts::probe_core_shutdown(terminating);
#ifdef MTS_ENABLE_OPT_S9_COMBAT
                    if (g_res_s9_combat.enabled) {
                        mts::shutdown_opt_s9_combat(terminating);
                    }
#endif
#ifdef MTS_ENABLE_OPT_S8_DAILY
                    if (g_res_s8_daily.enabled) {
                        mts::shutdown_opt_s8_daily(terminating);
                    }
#endif
#ifdef MTS_ENABLE_OPT_S7_POPMOD
                    if (g_res_s7_popmod.enabled) {
                        mts::shutdown_opt_s7_popmod(terminating);
                    }
#endif
#ifdef MTS_ENABLE_OPT_S7_INTERIOR
                    if (g_res_s7_interior.enabled) {
                        mts::shutdown_opt_s7_interior(terminating);
                    }
#endif
#ifdef MTS_ENABLE_OPT_S7_MONTHLY
                    if (g_res_s7_monthly.enabled) {
                        mts::shutdown_opt_s7_monthly(terminating);
                    }
#endif
#ifdef MTS_ENABLE_OPT_S6_RENDER
                    mts::shutdown_opt_s6_render(terminating);
#endif
#ifdef MTS_ENABLE_OPT_S5_DAILY
                    mts::shutdown_opt_s5_daily(terminating);
#endif
#ifdef MTS_ENABLE_OPT_S4_AI
                    mts::shutdown_opt_s4_ai(terminating);
#endif
#ifdef MTS_ENABLE_OPT_S4_MICRO
                    mts::shutdown_opt_s4_micro(terminating);
#endif
#ifdef MTS_ENABLE_OPT_S4_DAILY
                    mts::shutdown_opt_s4_daily(terminating);
#endif
#ifdef MTS_ENABLE_OPT_MICRO
                    mts::shutdown_opt_micro(terminating);
#endif
#ifdef MTS_ENABLE_OPT_DAILY
                    mts::shutdown_opt_daily(terminating);
#endif
#ifdef MTS_ENABLE_OPT_AI
                    mts::shutdown_opt_ai(terminating);
#endif
                    mts::shutdown_opt_scheduler(terminating);
                    mts::shutdown_opt_distmatrix(terminating);
                    mts::shutdown_opt_allocator(terminating);
                }
                if (!terminating) {
                    mts::mts_uninstall_all_detours();
                }
            }
            break;

        default:
            break;
    }
    return TRUE;
}
