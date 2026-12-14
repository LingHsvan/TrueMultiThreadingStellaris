#pragma once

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
    uint32_t    perf_cores                 = 0;
    uint32_t    efficiency_cores           = 0;
    uint32_t    cacheline_size             = 64;
    uint32_t    page_size                  = 4096;
};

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
