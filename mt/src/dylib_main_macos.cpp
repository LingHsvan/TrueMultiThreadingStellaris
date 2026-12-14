#include "config.h"
#include "hook.h"
#include "mt_module.h"
#include "opt_ai.h"
#include "opt_allocator.h"
#include "opt_distmatrix.h"
#include "opt_scheduler.h"
#include "pal/pal_env.h"
#include "pal/pal_sync.h"
#include "pal/pal_time.h"
#include "target_detect.h"
#include "topology.h"

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mutex>

namespace {

mts::MtsLock g_log_lock{};
FILE*        g_log_fp = nullptr;
bool         g_initialized_targets = false;

void dylib_logf(const char* fmt, ...) {
    std::lock_guard<mts::MtsLock> g(g_log_lock);
    if (!g_log_fp) return;
    const double t_sec = static_cast<double>(mts::mts_monotonic_ns()) / 1e9;
    std::fprintf(g_log_fp, "[%9.4f] ", t_sec);
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(g_log_fp, fmt, ap);
    va_end(ap);
    std::fputc('\n', g_log_fp);
    std::fflush(g_log_fp);
}

void open_log_file() {
    Dl_info dli{};
    const bool has_dli =
        (::dladdr(reinterpret_cast<const void*>(&open_log_file), &dli) != 0 && dli.dli_fname != nullptr);
    const char* dylib_slash = has_dli ? std::strrchr(dli.dli_fname, '/') : nullptr;

    char env_path[780] = {};
    const bool has_env_log =
        (mts::mts_env_get("MTS_MT_LOG", env_path, sizeof(env_path)) && env_path[0] != '\0') ||
        (mts::mts_env_get("MTS_LOG_PATH", env_path, sizeof(env_path)) && env_path[0] != '\0');
    if (has_env_log) {
        g_log_fp = std::fopen(env_path, "w");
        if (g_log_fp) return;
        if (env_path[0] != '/' && dylib_slash) {
            char rel_log[780] = {};
            const size_t dir_len = static_cast<size_t>(dylib_slash - dli.dli_fname);
            if (dir_len + 1u + std::strlen(env_path) < sizeof(rel_log)) {
                std::memcpy(rel_log, dli.dli_fname, dir_len);
                std::snprintf(rel_log + dir_len, sizeof(rel_log) - dir_len, "/%s", env_path);
                g_log_fp = std::fopen(rel_log, "w");
                if (g_log_fp) return;
            }
        }
    }

    if (dylib_slash) {
        char local_log[780] = {};
        const size_t dir_len = static_cast<size_t>(dylib_slash - dli.dli_fname);
        if (dir_len + sizeof("/stellaris_mt.log") < sizeof(local_log)) {
            std::memcpy(local_log, dli.dli_fname, dir_len);
            std::snprintf(local_log + dir_len, sizeof(local_log) - dir_len, "/stellaris_mt.log");
            g_log_fp = std::fopen(local_log, "w");
            if (g_log_fp) return;
        }
    }

    g_log_fp = std::fopen("/tmp/stellaris_mt.log", "w");
}

uintptr_t find_main_executable_base() noexcept {
    const uint32_t count = ::_dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const struct mach_header* hdr = ::_dyld_get_image_header(i);
        if (!hdr) continue;
        if (hdr->magic == MH_MAGIC_64) {
            const auto* hdr64 = reinterpret_cast<const struct mach_header_64*>(hdr);
            if (hdr64->filetype == MH_EXECUTE) {
                return reinterpret_cast<uintptr_t>(hdr64);
            }
        }
    }
    return 0u;
}

void format_uuid_hex(const uint8_t uuid[16], char out[37]) {
    std::snprintf(
        out, 37,
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        uuid[0], uuid[1], uuid[2], uuid[3],
        uuid[4], uuid[5], uuid[6], uuid[7],
        uuid[8], uuid[9], uuid[10], uuid[11],
        uuid[12], uuid[13], uuid[14], uuid[15]);
}

__attribute__((constructor(65535)))
void mts_dylib_init() {
    // Load companion stellaris_mt.ini first (process env vars always win)
    // so MTS_MT_LOG / MTS_LOG_PATH from INI can take effect on log creation.
    const mts::IniLoadResult ini = mts::config_load_ini_for_module(
        reinterpret_cast<MtsModuleHandle>(reinterpret_cast<uintptr_t>(&mts_dylib_init)));

    open_log_file();
    mts::mts_set_hook_logger(&dylib_logf);

    const uintptr_t exe_base = find_main_executable_base();
    dylib_logf("=== libstellaris_mt.dylib (macOS ARM64) initializing | exe_base=0x%llx ===",
               static_cast<unsigned long long>(exe_base));

    if (ini.found) {
        dylib_logf("INI loaded: %s (applied=%u skipped_env=%u)",
                   ini.ini_path_utf8, ini.keys_loaded, ini.keys_skipped_env);
    }

    if (exe_base == 0u) {
        dylib_logf("Main MH_EXECUTE image not found -> safe pass-through (0 hooks installed)");
        return;
    }

    // Strict Mach-O target detection gate before touching __TEXT or allocating MAP_JIT
    const mts::TargetBuildInfo target = mts::detect_stellaris_target(exe_base);
    char uuid_str[37] = {};
    format_uuid_hex(target.mach_uuid, uuid_str);
    dylib_logf("Target detect: %s | LC_UUID=%s | __TEXT vmsize=0x%llx",
               target.label, uuid_str, static_cast<unsigned long long>(target.text_vmsize));

    if (target.target != mts::StellarisTarget::V452_9776_MACOS) {
        dylib_logf("Unrecognized host Mach-O binary -> safe pass-through (0 hooks installed)");
        return;
    }

    const mts::CpuTopologyInfo topo = mts::query_cpu_topology();
    dylib_logf("CPU Topology: %s | phys=%u logical=%u perf=%u eff=%u cacheline=%uB page=%uB",
               topo.cpu_brand, topo.physical_cores, topo.logical_processors,
               topo.perf_cores, topo.efficiency_cores, topo.cacheline_size, topo.page_size);

    if (!mts::hook_engine_init(exe_base)) {
        dylib_logf("WARNING: hook_engine_init failed to reserve near MAP_JIT slab; using 16B fallback");
    }

    mts::MtContext ctx{};
    ctx.exe_base             = exe_base;
    ctx.exe_module           = reinterpret_cast<MtsModuleHandle>(exe_base);
    ctx.dll_module           = reinterpret_cast<MtsModuleHandle>(reinterpret_cast<uintptr_t>(&mts_dylib_init));
    ctx.physical_cores       = topo.physical_cores;
    ctx.logical_processors   = topo.logical_processors;
    ctx.l3_group_count       = topo.l3_group_count;
    ctx.is_asymmetric_vcache = topo.is_asymmetric_vcache;
    ctx.vcache_ccd_mask      = topo.vcache_ccd_mask;
    ctx.other_ccd_mask       = topo.other_ccd_mask;
    ctx.is_amd_cpu           = topo.is_amd_cpu;
    ctx.log_fn               = &dylib_logf;
    ctx.perf_cores           = topo.perf_cores;
    ctx.efficiency_cores     = topo.efficiency_cores;

    const mts::OptModuleResult r_sched = mts::init_opt_scheduler(ctx);
    dylib_logf("Module %-12s enabled=%d installed=%d hooks_ok=%u hooks_failed=%u | %s",
               r_sched.name, r_sched.enabled ? 1 : 0, r_sched.installed ? 1 : 0,
               r_sched.hooks_ok, r_sched.hooks_failed, r_sched.summary);

    const mts::OptModuleResult r_alloc = mts::init_opt_allocator(ctx);
    dylib_logf("Module %-12s enabled=%d installed=%d hooks_ok=%u hooks_failed=%u | %s",
               r_alloc.name, r_alloc.enabled ? 1 : 0, r_alloc.installed ? 1 : 0,
               r_alloc.hooks_ok, r_alloc.hooks_failed, r_alloc.summary);

    const mts::OptModuleResult r_dm = mts::init_opt_distmatrix(ctx);
    dylib_logf("Module %-12s enabled=%d installed=%d hooks_ok=%u hooks_failed=%u | %s",
               r_dm.name, r_dm.enabled ? 1 : 0, r_dm.installed ? 1 : 0,
               r_dm.hooks_ok, r_dm.hooks_failed, r_dm.summary);

    const mts::OptModuleResult r_ai = mts::init_opt_ai(ctx);
    dylib_logf("Module %-12s enabled=%d installed=%d hooks_ok=%u hooks_failed=%u | %s",
               r_ai.name, r_ai.enabled ? 1 : 0, r_ai.installed ? 1 : 0,
               r_ai.hooks_ok, r_ai.hooks_failed, r_ai.summary);

    g_initialized_targets = true;
}

__attribute__((destructor))
void mts_dylib_fini() {
    if (g_initialized_targets) {
        char sched_json[1024] = {};
        size_t spos = 0;
        mts::append_opt_scheduler_json(sched_json, sizeof(sched_json), &spos);

        char alloc_json[1024] = {};
        size_t apos = 0;
        mts::append_opt_allocator_json(alloc_json, sizeof(alloc_json), &apos);

        char dm_json[1024] = {};
        size_t dpos = 0;
        mts::append_opt_distmatrix_json(dm_json, sizeof(dm_json), &dpos);

        char ai_json[2048] = {};
        size_t aipos = 0;
        mts::append_opt_ai_json(ai_json, sizeof(ai_json), &aipos);

        dylib_logf("SHUTDOWN scheduler=%s", sched_json);
        dylib_logf("SHUTDOWN allocator=%s", alloc_json);
        dylib_logf("SHUTDOWN distmatrix=%s", dm_json);
        dylib_logf("SHUTDOWN ai=%s", ai_json);

        mts::shutdown_opt_ai(true);
        mts::shutdown_opt_distmatrix(true);
        mts::shutdown_opt_allocator(true);
        mts::shutdown_opt_scheduler(true);
    }
    std::lock_guard<mts::MtsLock> g(g_log_lock);
    if (g_log_fp) {
        std::fflush(g_log_fp);
        std::fclose(g_log_fp);
        g_log_fp = nullptr;
    }
}

} // namespace
