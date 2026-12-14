#include "mac_config.h"
#include "mac_hook.h"
#include "mac_module.h"
#include "mac_topology.h"

#include <cstdio>
#include <cstring>

#if !defined(MTS_MAC_STANDALONE_CORE)
#if __has_include("opt_mac_scheduler.h")
#include "opt_mac_scheduler.h"
#define MTS_MAC_HAS_SCHEDULER 1
#endif
#if __has_include("opt_mac_distmatrix.h")
#include "opt_mac_distmatrix.h"
#define MTS_MAC_HAS_DISTMATRIX 1
#endif
#if __has_include("opt_mac_ai.h")
#include "opt_mac_ai.h"
#define MTS_MAC_HAS_AI 1
#endif
#if __has_include("opt_mac_popmod.h")
#include "opt_mac_popmod.h"
#define MTS_MAC_HAS_POPMOD 1
#endif
#if __has_include("opt_mac_daily_micro.h")
#include "opt_mac_daily_micro.h"
#define MTS_MAC_HAS_DAILY_MICRO 1
#endif
#if __has_include("opt_mac_render.h")
#include "opt_mac_render.h"
#define MTS_MAC_HAS_RENDER 1
#endif
#endif // !defined(MTS_MAC_STANDALONE_CORE)

namespace mts::mac {

namespace {

bool            g_mac_active         = false;
uintptr_t       g_exe_base           = 0;
MacModuleStatus g_mod_statuses[6]    = {};
size_t          g_mod_status_count   = 0;

static void record_and_log_module(const char* fallback_name, const MacModuleStatus& st) noexcept {
    if (g_mod_status_count < (sizeof(g_mod_statuses) / sizeof(g_mod_statuses[0]))) {
        g_mod_statuses[g_mod_status_count++] = st;
    }
    const char* label = (st.name && st.name[0] != '\0') ? st.name : fallback_name;
    mac_log(
        "MODULE %-18s enabled=%d installed=%d hooks_ok=%u hooks_failed=%u detail=\"%s\"",
        label,
        st.enabled ? 1 : 0,
        st.installed ? 1 : 0,
        st.hooks_ok,
        st.hooks_failed,
        st.detail);
}

static void mac_orchestrator_startup() noexcept {
    uintptr_t exe_base = 0;
    uint8_t exe_uuid[16] = {};
    const char* exe_path = nullptr;
    const bool found_exe = mac_find_main_executable(&exe_base, exe_uuid, &exe_path);

    const bool uuid_matches =
        found_exe && (std::memcmp(exe_uuid, kStellarisV462Arm64Uuid, sizeof(kStellarisV462Arm64Uuid)) == 0);

    if (!uuid_matches) {
        // Non-Stellaris process (or unsupported Stellaris build): do NOT load INI or allocate VM slabs.
        // Only emit 1 pass-through diagnostic line if `MTS_MT_LOG` is explicitly set in environment.
        mac_log_init();
        if (mac_log_is_enabled()) {
            char got_uuid_str[37] = "NONE";
            if (found_exe) {
                mac_format_uuid(exe_uuid, got_uuid_str);
            }
            char exp_uuid_str[37] = {};
            mac_format_uuid(kStellarisV462Arm64Uuid, exp_uuid_str);
            mac_log(
                "PASS-THROUGH: main executable '%s' (LC_UUID=%s != %s); 0 hooks installed.",
                exe_path ? exe_path : "<unknown>",
                got_uuid_str,
                exp_uuid_str);
            mac_log_shutdown();
        }
        return;
    }

    // Target verified as Stellaris v4.6.2 (9281) native arm64 slice!
    // Load `stellaris_mt.ini` (or `MTS_CONFIG_PATH`) with strict env-var-wins precedence.
    const MacIniLoadResult ini_res =
        mac_config_load_default_ini(reinterpret_cast<const void*>(&mac_orchestrator_startup));

    mac_log_init();

    char uuid_str[37] = {};
    mac_format_uuid(exe_uuid, uuid_str);

    if (!mac_env_bool("MTS_ENABLED", true)) {
        mac_log("DISABLED via MTS_ENABLED=0 for '%s' (LC_UUID=%s); 0 hooks installed.",
                exe_path ? exe_path : "stellaris",
                uuid_str);
        return;
    }

    const MacCpuTopology topo = mac_detect_topology();
    mac_hook_init(exe_base, &mac_log);

    mac_log(
        "INIT   Stellaris v4.6.2 (9281) arm64 verified: base=0x%llx uuid=%s exe=\"%s\"",
        static_cast<unsigned long long>(exe_base),
        uuid_str,
        exe_path ? exe_path : "stellaris");
    mac_log(
        "CONFIG ini_found=%d path=\"%s\" loaded=%u skipped_env=%u ignored=%u",
        ini_res.found ? 1 : 0,
        ini_res.ini_path,
        ini_res.keys_loaded,
        ini_res.keys_skipped_env,
        ini_res.keys_ignored);
    mac_log(
        "TOPO   total_cores=%u p_cores=%u e_cores=%u p_l2_bytes=%llu cntfrq_hz=%llu",
        topo.total_cores,
        topo.p_cores,
        topo.e_cores,
        static_cast<unsigned long long>(topo.p_l2_bytes),
        static_cast<unsigned long long>(topo.cntfrq_hz));

    g_exe_base         = exe_base;
    g_mac_active       = true;
    g_mod_status_count = 0;

    MacContext ctx{};
    ctx.exe_base       = exe_base;
    ctx.topo           = topo;
    ctx.log_fn         = &mac_log;
    ctx.install_detour = &mac_install_detour;
    ctx.apply_patch    = &mac_apply_patch;
    ctx.uninstall_hook = &mac_uninstall_hook;

#if defined(MTS_MAC_HAS_SCHEDULER)
    record_and_log_module("opt_mac_scheduler", init_opt_mac_scheduler(ctx));
#endif
#if defined(MTS_MAC_HAS_DISTMATRIX)
    record_and_log_module("opt_mac_distmatrix", init_opt_mac_distmatrix(ctx));
#endif
#if defined(MTS_MAC_HAS_AI)
    record_and_log_module("opt_mac_ai", init_opt_mac_ai(ctx));
#endif
#if defined(MTS_MAC_HAS_POPMOD)
    record_and_log_module("opt_mac_popmod", init_opt_mac_popmod(ctx));
#endif
#if defined(MTS_MAC_HAS_DAILY_MICRO)
    record_and_log_module("opt_mac_daily_micro", init_opt_mac_daily_micro(ctx));
#endif
#if defined(MTS_MAC_HAS_RENDER)
    record_and_log_module("opt_mac_render", init_opt_mac_render(ctx));
#endif

    (void)record_and_log_module;
    (void)ctx;

    uint32_t mods_installed = 0;
    for (size_t i = 0; i < g_mod_status_count; ++i) {
        if (g_mod_statuses[i].installed) {
            ++mods_installed;
        }
    }

    const MacHookStats hs = mac_hook_get_stats();
    mac_log(
        "READY  modules_installed=%u/%zu detours=%u patches=%u slabs=%u pages_remapped=%u",
        mods_installed,
        g_mod_status_count,
        hs.detours_active,
        hs.patches_active,
        hs.slabs_allocated,
        hs.pages_remapped);
}

static void mac_orchestrator_shutdown() noexcept {
    if (!g_mac_active) {
        return;
    }

#if defined(MTS_MAC_HAS_RENDER)
    shutdown_opt_mac_render();
#endif
#if defined(MTS_MAC_HAS_DAILY_MICRO)
    shutdown_opt_mac_daily_micro();
#endif
#if defined(MTS_MAC_HAS_POPMOD)
    shutdown_opt_mac_popmod();
#endif
#if defined(MTS_MAC_HAS_AI)
    shutdown_opt_mac_ai();
#endif
#if defined(MTS_MAC_HAS_DISTMATRIX)
    shutdown_opt_mac_distmatrix();
#endif
#if defined(MTS_MAC_HAS_SCHEDULER)
    shutdown_opt_mac_scheduler();
#endif

    // Only unpatch `.text` during process exit if explicitly requested (matching Windows DllMain safety:
    // unjoined worker threads must not race mid-unpatch during normal exit()).
    if (mac_env_bool("MTS_UNHOOK_ON_EXIT", false)) {
        mac_uninstall_all_hooks();
    }

    mac_log("SHUTDOWN complete.");
    mac_log_shutdown();
    g_mac_active = false;
}

__attribute__((constructor))
static void mts_mac_dylib_ctor() {
    mac_orchestrator_startup();
}

__attribute__((destructor))
static void mts_mac_dylib_dtor() {
    mac_orchestrator_shutdown();
}

} // namespace

} // namespace mts::mac

extern "C" __attribute__((visibility("default")))
uint32_t mts_mac_is_active() noexcept {
    return mts::mac::g_mac_active ? 1u : 0u;
}
