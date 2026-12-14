#pragma once

#include <cstddef>
#include <cstdint>
#include <windows.h>

namespace mts {

using MtLogFn = void (*)(const char* fmt, ...);

struct MtContext {
    uintptr_t exe_base             = 0;
    HMODULE   exe_module           = nullptr;
    HMODULE   dll_module           = nullptr;
    uint32_t  physical_cores       = 0;
    uint32_t  logical_processors   = 0;
    uint32_t  l3_group_count       = 0;
    bool      is_asymmetric_vcache = false;
    uint64_t  vcache_ccd_mask      = 0;
    uint64_t  other_ccd_mask       = 0;
    bool      is_amd_cpu           = false;
    MtLogFn   log_fn               = nullptr;
};

struct OptModuleResult {
    const char* name         = "";
    bool        enabled      = false;
    bool        installed    = false;
    uint32_t    hooks_ok     = 0;
    uint32_t    hooks_failed = 0;
    char        summary[256] = {};
};

// ============================================================================
// Shared host helpers (implemented in mt/src/hook.cpp so standalone tests
// can link directly against hook.cpp without pulling in dllmain/probe).
// ============================================================================

struct HookTxMark {
    size_t detour_mark     = 0;
    size_t code_patch_mark = 0;
};

// Check whether [addr, addr + len) is fully committed, readable (not PAGE_NOACCESS / PAGE_GUARD) across VirtualQuery regions.
bool   mts_is_readable_range(uintptr_t addr, size_t len) noexcept;
// Return how many leading bytes in [addr, addr + max_len) are continuously committed & readable.
size_t mts_readable_prefix_bytes(uintptr_t addr, size_t max_len) noexcept;

// Configure optional logger used by mts_install_detour / mts_apply_code_patch.
void mts_set_hook_logger(MtLogFn log_fn);

// Install a raw C/C++ detour hook using the +-1.5 GiB near-slab 5B E9 / 14B FF 25 relocator.
// Verifies expected_sig (if non-null and sig_len > 0) before patching and rejects double-hooking
// of an already-detoured target address. Writes the callable original trampoline to *out_orig_trampoline.
bool mts_install_detour(
    const char*    name,
    uintptr_t      target,
    void*          detour_fn,
    void**         out_orig_trampoline,
    const uint8_t* expected_sig,
    size_t         sig_len);

// Apply an in-place verified machine-code patch (verifies expected_bytes, VirtualProtect RWX,
// writes patch_bytes, restores protection, and calls FlushInstructionCache).
bool mts_apply_code_patch(
    const char*    name,
    uintptr_t      target,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t         len);

// Allocate `size` bytes of RWX executable code memory within +-1.5 GiB of `near_addr`
// (for custom mid-function trampolines / hot stubs). Returns nullptr on failure.
void* mts_alloc_near_exec(uintptr_t near_addr, size_t size);

// Query whether `target` has already been detoured via mts_install_detour.
bool mts_is_target_detoured(uintptr_t target);

// Uninstall a single managed detour at `target` (installed via mts_install_detour), restoring original bytes.
bool       mts_uninstall_detour(uintptr_t target) noexcept;
// Capture current managed detour/code-patch watermarks and roll back everything installed after `mark` in reverse LIFO order.
HookTxMark mts_hook_tx_begin() noexcept;
void       mts_hook_tx_rollback(HookTxMark mark) noexcept;

// Restore all detours and code patches installed via mts_install_detour / mts_apply_code_patch.
// Only call on dynamic unload (never during ExitProcess).
void mts_uninstall_all_detours();

// Environment variable parsers.
bool mts_env_bool(const wchar_t* name, bool default_val);
int  mts_env_int(const wchar_t* name, int default_val);

// Safe bounded JSON printf helper for append_opt_*_json implementations.
void mts_json_appendf(char* buf, size_t buf_cap, size_t* pos, const char* fmt, ...);

// Optional zero-hook mid-tick render pre-gates (registered by opt_s6_render and opt_s9_combat,
// queried by opt_s5_daily's 0x00a44970 and opt_scheduler's 0x002e8390 without cross-module link coupling).
using MidTickPreGateFn = bool (*)() noexcept;
void mts_set_midtick_pregate(MidTickPreGateFn fn) noexcept;
void mts_set_midtick_s9_pregate(MidTickPreGateFn fn) noexcept;
bool mts_check_midtick_pregate() noexcept;

// Query executable trampoline near-slab usage (for MTS_MEM_DIAG commit accounting).
void mts_get_hook_slab_stats(
    size_t* out_slab_count,
    size_t* out_committed_bytes,
    size_t* out_used_bytes) noexcept;

// Zero-hook periodic maintenance / memory-diagnostic poll callback (registered by mem_diag,
// polled cheaply via GetTickCount64 throttle on outer render / daily boundaries).
using PeriodicMaintFn = void (*)() noexcept;
void mts_set_periodic_maint_cb(PeriodicMaintFn fn) noexcept;
void mts_poll_periodic_maint() noexcept;

// Low-memory mode helpers:
//   - mts_is_low_mem_mode_explicit(): true when MTS_LOW_MEM_MODE=1/true/yes.
//   - mts_is_low_memory_host(): true when MTS_LOW_MEM_MODE=1, or when MTS_LOW_MEM_MODE is
//     unset/"auto" and host physical RAM <= 18 GiB (e.g. 16 GB laptops/PCs).
//   - mts_cap_helper_pool_threads(): caps default helper-pool thread count to <= 4 when
//     MTS_LOW_MEM_MODE=1 is explicitly active.
bool     mts_is_low_mem_mode_explicit() noexcept;
bool     mts_is_low_memory_host(uint64_t* out_total_phys_mb = nullptr) noexcept;
uint32_t mts_cap_helper_pool_threads(uint32_t default_thr) noexcept;

// ============================================================================
// Stage 3A Optimization Module Entry Points
// ============================================================================

// Module 1: All-Pairs Galactic Distance Matrix Accelerator (MTS_OPT_DISTMATRIX)
OptModuleResult init_opt_distmatrix(const MtContext& ctx);
void            shutdown_opt_distmatrix(bool process_terminating);
void            append_opt_distmatrix_json(char* buf, size_t buf_cap, size_t* pos);

// Module 2: AMD 3D V-Cache L3-Preserving mimalloc Allocator (MTS_OPT_ALLOCATOR)
OptModuleResult init_opt_allocator(const MtContext& ctx);
void            shutdown_opt_allocator(bool process_terminating);
void            append_opt_allocator_json(char* buf, size_t buf_cap, size_t* pos);

// Module 3: Clausewitz Scheduler & AMD 3D V-Cache Low-Level Sync/Topology Module
// (MTS_OPT_WAKEFIX, MTS_OPT_TASKSLAB, MTS_OPT_AFFINITY, MTS_SMT_THREADS,
//  MTS_OPT_ZEN_SPIN, MTS_OPT_TTAS, MTS_MIDTICK_RENDER_HZ)
OptModuleResult init_opt_scheduler(const MtContext& ctx);
void            shutdown_opt_scheduler(bool process_terminating);
void            append_opt_scheduler_json(char* buf, size_t buf_cap, size_t* pos);

// ============================================================================
// Stage 3B Optimization Module Entry Points (default OFF unless MTS_OPT_*=1)
// ============================================================================

// Module 4: UpdateAI / CAICountry Optimization & Parallelization (MTS_OPT_AI)
OptModuleResult init_opt_ai(const MtContext& ctx);
void            shutdown_opt_ai(bool process_terminating);
void            append_opt_ai_json(char* buf, size_t buf_cap, size_t* pos);

// Module 5: DailyUpdate Optimization & Parallelization (MTS_OPT_DAILY)
OptModuleResult init_opt_daily(const MtContext& ctx);
void            shutdown_opt_daily(bool process_terminating);
void            append_opt_daily_json(char* buf, size_t buf_cap, size_t* pos);

// Module 6: MicroUpdate / MonthlyUpdate Optimization & Parallelization (MTS_OPT_MICRO)
OptModuleResult init_opt_micro(const MtContext& ctx);
void            shutdown_opt_micro(bool process_terminating);
void            append_opt_micro_json(char* buf, size_t buf_cap, size_t* pos);

// ============================================================================
// Stage 4 Optimization Module Entry Points (default OFF unless MTS_OPT_S4_*=1)
// ============================================================================

// Module 7: Stage 4 DailyUpdate Optimization & Parallelization (MTS_OPT_S4_DAILY)
OptModuleResult init_opt_s4_daily(const MtContext& ctx);
void            shutdown_opt_s4_daily(bool process_terminating);
void            append_opt_s4_daily_json(char* buf, size_t buf_cap, size_t* pos);

// Module 8: Stage 4 MicroUpdate Optimization & Parallelization (MTS_OPT_S4_MICRO)
OptModuleResult init_opt_s4_micro(const MtContext& ctx);
void            shutdown_opt_s4_micro(bool process_terminating);
void            append_opt_s4_micro_json(char* buf, size_t buf_cap, size_t* pos);

// Module 9: Stage 4 UpdateAI / MonthlyUpdate / Cross-Phase Optimization (MTS_OPT_S4_AI)
OptModuleResult init_opt_s4_ai(const MtContext& ctx);
void            shutdown_opt_s4_ai(bool process_terminating);
void            append_opt_s4_ai_json(char* buf, size_t buf_cap, size_t* pos);

// ============================================================================
// Stage 5 Optimization Module Entry Points (default OFF unless MTS_OPT_S5_*=1)
// ============================================================================

// Module 10: Stage 5 Deep DailyUpdate Overhaul (MTS_OPT_S5_DAILY)
OptModuleResult init_opt_s5_daily(const MtContext& ctx);
void            shutdown_opt_s5_daily(bool process_terminating);
void            append_opt_s5_daily_json(char* buf, size_t buf_cap, size_t* pos);

// ============================================================================
// Stage 6 Render Pipeline Optimization Module (default OFF unless MTS_OPT_S6_RENDER=1)
// ============================================================================

// Module 11: Stage 6 2D GUI / MapIcon / Input / Smart Fast-Forward Render Pacing
OptModuleResult init_opt_s6_render(const MtContext& ctx);
void            shutdown_opt_s6_render(bool process_terminating);
void            append_opt_s6_render_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
