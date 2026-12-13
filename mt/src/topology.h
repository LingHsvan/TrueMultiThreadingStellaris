#pragma once

#include <cstddef>
#include <cstdint>

namespace mts {

constexpr uint32_t kMaxL3Groups = 32;

struct L3GroupInfo {
    uint32_t group_index     = 0;
    uint16_t processor_group = 0;
    uint64_t logical_mask    = 0;
    uint32_t logical_count   = 0;
    uint32_t physical_cores  = 0;
    uint64_t l3_size_bytes   = 0;
};

struct CpuTopologyInfo {
    char        cpu_brand[64]              = {};
    char        cpu_vendor[16]             = {};
    bool        is_amd_cpu                 = false;
    uint32_t    logical_processors         = 0;
    uint32_t    physical_cores             = 0;
    uint32_t    l3_group_count             = 0;
    L3GroupInfo l3_groups[kMaxL3Groups]    = {};
    uint32_t    cores_per_ccd              = 0;
    bool        is_asymmetric_vcache       = false;
    uint64_t    vcache_ccd_mask            = 0;
    uint64_t    other_ccd_mask             = 0;

    // Portable Big.LITTLE / Hybrid P-tier vs E-tier topology model:
    // Maps Win32 RelationProcessorCore Processor.EfficiencyClass on Windows x64/ARM64
    // (Intel 12th-15th Gen / Core Ultra, Windows on ARM) and generalizes cleanly to
    // Apple Silicon hw.perflevel0 (P) / hw.perflevel1 (E) QoS tiers.
    bool        is_hybrid_pe               = false;
    uint64_t    p_core_mask                = 0;
    uint64_t    e_core_mask                = 0;
    uint32_t    p_physical_cores           = 0;
    uint32_t    e_physical_cores           = 0;
    uint32_t    p_logical_count            = 0;
    uint32_t    e_logical_count            = 0;
};

struct CoreEfficiencyEntry {
    uint16_t processor_group  = 0;
    uint8_t  efficiency_class = 0;
    uint32_t logical_count    = 0; // 0 = auto popcount(logical_mask)
    uint64_t logical_mask     = 0;
};

// Pure helper classifying physical-core records into P-tier (highest EfficiencyClass)
// and E-tier (lower EfficiencyClass / LP-E) masks and counts. Sets `is_hybrid_pe = true`
// iff `>= 2` distinct EfficiencyClass values are observed.
void classify_hybrid_efficiency_tiers(
    const CoreEfficiencyEntry* cores,
    size_t                     core_count,
    CpuTopologyInfo*           out_info) noexcept;

// Cross-architecture auto thread-count selector used when MTS_SMT_THREADS <= 0 (auto).
int32_t compute_auto_smt_threads(const CpuTopologyInfo& topo) noexcept;

// Parse MTS_OPT_ZEN_SPIN environment setting:
//   0 = explicitly disabled
//   1 = auto (enabled on AuthenticAMD Zen CPUs, disabled on non-AMD CPUs)
//   2 = forced enabled on all CPUs (even non-AMD)
int32_t parse_zen_spin_mode_env() noexcept;
bool    resolve_zen_spin_enabled(int32_t zen_spin_mode, bool is_amd_cpu) noexcept;

// Returns true if MTS_SMT_THREADS is present in the process environment (including "0" / "auto").
bool    is_smt_threads_env_present() noexcept;

struct SchedulerTopologyPlan {
    bool     is_hybrid_pe              = false;
    bool     symmetric_dual_ccd        = false;
    bool     smt_is_auto               = false;
    int32_t  effective_smt_threads     = 0;           // >0 overrides PdxGetCpuCount / _Thrd_hardware_concurrency
    int32_t  bn_total_cap              = 0;           // >0 caps BelowNormal / LongTaskPool workers
    uint64_t primary_core_mask         = 0;           // p_core_mask (Hybrid) or vcache_ccd_mask (AMD/Homogeneous)
    uint64_t offload_core_mask         = 0;           // e_core_mask (Hybrid) or other_ccd_mask (Dual-CCD)
    bool     pin_main_and_abovenormal  = false;       // Soft-assign Main & AboveNormal to primary_core_mask
    bool     pin_normal_to_primary     = false;       // Soft-assign Normal/Short workers (up to normal_primary_worker_cap)
    uint32_t normal_primary_worker_cap = 0xFFFFFFFFu; // First K Normal/Short workers assigned to primary_core_mask
    bool     demote_excess_short_v314  = false;       // v3.14 Asymmetric X3D: overflow excess ShortTask to CCD1 @ BELOW_NORMAL
    bool     bn_use_lowest_prio        = false;       // Single-CCD explicit MTS_BELOWNORMAL_LOWEST=1 only
    int32_t  zen_spin_mode             = 0;           // 0=off, 1=auto(AMD-only), 2=forced
    bool     zen_spin_on               = false;
    bool     zen_spin_auto_gated_off   = false;
};

// Pure cross-target (v4.6.2 & v3.14) scheduler topology & auto-tuning planner.
SchedulerTopologyPlan compute_scheduler_topology_plan(
    const CpuTopologyInfo& topo,
    bool                   affinity_on,
    bool                   smt_requested,
    int32_t                raw_smt_threads,
    int32_t                belownormal_max_env,
    int32_t                zen_spin_mode,
    bool                   symmetric_ccd_pin,
    bool                   belownormal_lowest) noexcept;

struct StellarisPoolInfo {
    bool     pool_initialized         = false;
    bool     enable_task_threads      = false;
    int32_t  abovenormal_workers      = 0;
    int32_t  normal_workers           = 0;
    int32_t  belownormal_workers      = 0;
    int32_t  parallelfor_participants = 0;
};

// Query host CPU topology via GetLogicalProcessorInformationEx + CPUID.
CpuTopologyInfo query_cpu_topology();

// Read live CPdxTaskPool worker counts from stellaris.exe memory (safe if pool not yet initialized).
StellarisPoolInfo query_stellaris_pool(uintptr_t exe_base);

} // namespace mts
