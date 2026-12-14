#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <windows.h>

namespace mts {

struct MemDiagLargeBlockInfo {
    uintptr_t base         = 0;
    uint64_t  commit_bytes = 0;
    uint64_t  span_bytes   = 0;
    DWORD     protect      = 0;
};

struct MemDiagDllLargeAttribution {
    char     dll_name[48] = {};
    double   active_mb    = 0.0;
    uint64_t active_bytes = 0;
    uint32_t active_count = 0;
};

struct MemDiagPurgeDelta {
    double pre_priv_mb   = 0.0;
    double post_priv_mb  = 0.0;
    double freed_priv_mb = 0.0;
    double pre_mi_mb     = 0.0;
    double post_mi_mb    = 0.0;
    double freed_mi_mb   = 0.0;
};

struct MemDiagSnapshot {
    // System physical RAM & system-wide commit limit (GlobalMemoryStatusEx)
    uint64_t phys_total_mb               = 0;
    uint64_t phys_avail_mb               = 0;
    uint64_t sys_commit_limit_mb         = 0;
    uint64_t sys_commit_used_mb          = 0;
    uint64_t sys_commit_avail_mb         = 0;
    uint32_t sys_commit_load_pct         = 0;

    // Process commit charge & working set (K32GetProcessMemoryInfo)
    double   private_usage_mb            = 0.0; // Exact Windows Commit Charge (Event 2004 metric)
    double   working_set_mb              = 0.0;
    double   peak_working_set_mb         = 0.0;
    double   peak_pagefile_mb            = 0.0;
    uint32_t page_faults                 = 0;
    uint32_t thread_count                = 0;

    // VirtualQuery process address-space totals
    double   vq_commit_total_mb          = 0.0;
    double   vq_commit_private_mb        = 0.0;
    double   vq_commit_image_mb          = 0.0;
    double   vq_commit_mapped_mb         = 0.0;
    double   vq_reserve_private_mb       = 0.0;

    // AllocationBase-grouped MEM_PRIVATE breakdown
    double   mimalloc_arenas_commit_mb   = 0.0;
    double   mimalloc_arenas_reserve_mb  = 0.0;
    uint32_t mimalloc_arenas_count       = 0;

    double   nt_heap_segs_commit_mb      = 0.0;
    uint32_t nt_heap_segs_count          = 0;

    double   thread_stacks_commit_mb     = 0.0;
    double   thread_stacks_reserve_mb    = 0.0;
    uint32_t thread_stacks_count         = 0;

    double   rwx_slabs_commit_mb         = 0.0;
    uint32_t rwx_slabs_count             = 0;

    // Non-mimalloc / non-NT-Heap >= 16 MiB private commit split:
    //   - gpu_wc_commit_mb: PAGE_WRITECOMBINE / PAGE_NOCACHE committed pages (GPU driver mapped buffers)
    //   - other_large_ge16m_commit_mb: remaining normal RW/RO/RX >= 16 MiB private committed pages
    double                gpu_wc_commit_mb            = 0.0;
    uint32_t              gpu_wc_count                = 0;
    double                other_large_ge16m_commit_mb = 0.0;
    uint32_t              large_ge16m_count           = 0;
    uint32_t              large_ge16m_top_count       = 0;
    MemDiagLargeBlockInfo large_ge16m_top4[4]         = {};

    double   other_med_1_15m_commit_mb   = 0.0;
    double   other_small_lt1m_commit_mb  = 0.0;

    // MTS_MEM_DIAG=1 caller-DLL attribution for live VirtualAlloc/VirtualAllocEx >= 16 MiB blocks
    uint32_t                   large16m_dll_count = 0;
    MemDiagDllLargeAttribution large16m_by_dll[8] = {};

    // stellaris_mt internal PE & near-slab metadata
    size_t   hook_slabs_count            = 0;
    size_t   hook_slabs_commit_bytes     = 0;
    size_t   hook_slabs_used_bytes       = 0;
    size_t   dll_image_bytes             = 0;
    size_t   dll_tls_per_thread_bytes    = 0;
};

using MemDiagModuleSummaryFn = void (*)(char* buf, size_t cap) noexcept;
using MemDiagPurgeFn         = void (*)() noexcept;

// Capture a complete point-in-time VirtualQuery + Commit Charge snapshot of the current process.
// Pure KERNEL32 implementation (zero PSAPI.dll import table entry).
MemDiagSnapshot mem_diag_capture_snapshot(HMODULE dll_mod = nullptr) noexcept;

// Inspect the static PE .tls template size (per-thread bytes) of any loaded PE64 module.
size_t mem_diag_query_module_tls_bytes(HMODULE mod, size_t* out_image_bytes = nullptr) noexcept;

// Compute exact pre/post commit & mimalloc arena purge deltas (in MiB).
MemDiagPurgeDelta mem_diag_compute_purge_delta(
    const MemDiagSnapshot& pre_snap,
    const MemDiagSnapshot& post_snap) noexcept;

// Execute a HIGH_COMMIT_GUARD cycle (pre_snap -> purge_cb -> post_snap -> delta & snapshot logs).
MemDiagPurgeDelta mem_diag_run_high_commit_guard() noexcept;

// Query whether MTS_MEM_DIAG=1 VirtualAlloc >= 16 MiB caller-attribution hooks are active.
bool mem_diag_is_va_attribution_active() noexcept;

// Initialize MTS_MEM_DIAG periodic logger and automatic >=85% system-commit guard.
void mem_diag_init(
    HMODULE                dll_mod,
    MtLogFn                log_fn,
    MemDiagModuleSummaryFn mod_summary_fn = nullptr) noexcept;

// Register optional allocator purge callback (e.g. mi_collect(true)) invoked on high-commit guard.
void mem_diag_set_purge_cb(MemDiagPurgeFn purge_fn) noexcept;

// Emit a formatted [MEM_DIAG:<tag>] multi-line breakdown to the configured logger.
void mem_diag_log_snapshot(const char* tag) noexcept;

// Emit final shutdown snapshot (if MTS_MEM_DIAG=1 or high-commit guard triggered) and unregister callbacks.
void mem_diag_shutdown() noexcept;

} // namespace mts
