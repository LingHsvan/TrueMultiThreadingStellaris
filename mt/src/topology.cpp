#include "topology.h"

#include <algorithm>
#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <vector>
#include <windows.h>

namespace mts {

namespace {

static uint32_t popcount64(uint64_t v) noexcept {
    return static_cast<uint32_t>(__popcnt64(v));
}

static void query_cpu_vendor(char out[16], bool* out_is_amd) {
    std::memset(out, 0, 16);
    int regs[4] = {};
    __cpuid(regs, 0);
    // Vendor string order in CPUID leaf 0: EBX, EDX, ECX
    std::memcpy(out + 0, &regs[1], 4);
    std::memcpy(out + 4, &regs[3], 4);
    std::memcpy(out + 8, &regs[2], 4);
    out[12] = '\0';
    if (out_is_amd) {
        *out_is_amd = (std::strcmp(out, "AuthenticAMD") == 0);
    }
}

static void query_cpu_brand(char out[64]) {
    std::memset(out, 0, 64);
    int regs[4] = {};
    __cpuid(regs, static_cast<int>(0x80000000u));
    unsigned int max_ext = static_cast<unsigned int>(regs[0]);
    if (max_ext >= 0x80000004u) {
        for (unsigned int i = 0; i < 3; ++i) {
            __cpuid(regs, static_cast<int>(0x80000002u + i));
            std::memcpy(out + i * 16, regs, 16);
        }
        out[48] = '\0';
        char* p = out;
        while (*p == ' ') ++p;
        if (p != out) {
            std::memmove(out, p, std::strlen(p) + 1);
        }
        size_t len = std::strlen(out);
        while (len > 0 && out[len - 1] == ' ') {
            out[--len] = '\0';
        }
    }
}

struct CoreRecord {
    uint16_t group = 0;
    uint64_t mask  = 0;
};

} // namespace

void classify_hybrid_efficiency_tiers(
    const CoreEfficiencyEntry* cores,
    size_t                     core_count,
    CpuTopologyInfo*           out_info) noexcept
{
    if (!out_info) {
        return;
    }
    out_info->is_hybrid_pe     = false;
    out_info->p_core_mask      = 0;
    out_info->e_core_mask      = 0;
    out_info->p_physical_cores = 0;
    out_info->e_physical_cores = 0;
    out_info->p_logical_count  = 0;
    out_info->e_logical_count  = 0;

    if (!cores || core_count == 0) {
        return;
    }

    uint8_t min_eff = cores[0].efficiency_class;
    uint8_t max_eff = cores[0].efficiency_class;
    for (size_t i = 1; i < core_count; ++i) {
        if (cores[i].efficiency_class < min_eff) min_eff = cores[i].efficiency_class;
        if (cores[i].efficiency_class > max_eff) max_eff = cores[i].efficiency_class;
    }

    if (min_eff == max_eff) {
        return;
    }

    out_info->is_hybrid_pe = true;
    for (size_t i = 0; i < core_count; ++i) {
        const uint32_t lps = (cores[i].logical_count > 0)
                                 ? cores[i].logical_count
                                 : popcount64(cores[i].logical_mask);
        const uint64_t g0_mask = (cores[i].processor_group == 0) ? cores[i].logical_mask : 0ULL;
        if (cores[i].efficiency_class == max_eff) {
            ++out_info->p_physical_cores;
            out_info->p_logical_count += lps;
            out_info->p_core_mask     |= g0_mask;
        } else {
            ++out_info->e_physical_cores;
            out_info->e_logical_count += lps;
            out_info->e_core_mask     |= g0_mask;
        }
    }
}

int32_t compute_auto_smt_threads(const CpuTopologyInfo& topo) noexcept {
    if (topo.physical_cores == 0 && topo.logical_processors == 0) {
        return 0;
    }
    const uint32_t phys = (topo.physical_cores > 0) ? topo.physical_cores : topo.logical_processors;
    const uint32_t logi = (topo.logical_processors >= phys) ? topo.logical_processors : phys;

    uint32_t target = phys;

    // 1. Hybrid Big.LITTLE / P+E CPUs (Intel 12th-15th Gen, Core Ultra, ARM64 Big.LITTLE)
    if (topo.is_hybrid_pe && topo.p_physical_cores > 0 && topo.p_logical_count > 0) {
        if (topo.p_logical_count > topo.p_physical_cores) {
            // SMT P-cores (e.g. 12th-14th Gen Alder/Raptor Lake):
            // - 8P/16T + 12..16E (i7-14700HX, i9-13900K/14900K): 16 threads fills 100% of P-core
            //   hardware threads with zero E-core straggler barrier drag.
            // - 6P/12T + 8E (i5-13600K/14600K, phys=14): 14 threads (12 on P-cores + 2 overflow
            //   unpinned via OS Thread Director, never dropping below physical_cores up to 16).
            if (topo.p_logical_count >= 16u) {
                target = (std::min)(topo.p_logical_count, 20u);
            } else {
                target = (std::min)(16u, (std::max)(topo.p_logical_count, phys));
            }
        } else {
            // Non-SMT Hybrid (e.g. Arrow Lake Core Ultra 7 265K 8P+12E -> 14,
            // Core Ultra 7 270K Plus / 9 285K 8P+16E -> 16, Core Ultra 5 245K 6P+8E -> 10):
            // Never starve 20..24-core non-SMT Hybrid down to 8 P-core threads; combine all
            // P-cores with half the high-IPC Skymont/E-core tier while leaving the remaining
            // E-cores headroom for BelowNormal/LongTaskPool offload.
            target = std::clamp(topo.p_logical_count + topo.e_physical_cores / 2u,
                                topo.p_logical_count, 20u);
        }
    }
    // 2. Asymmetric Dual-CCD AMD 3D V-Cache (7950X3D/9950X3D 8C V-Cache -> 16, 7900X3D 6C V-Cache -> 12)
    else if (topo.is_asymmetric_vcache && topo.vcache_ccd_mask != 0) {
        const uint32_t vcache_lps = popcount64(topo.vcache_ccd_mask);
        target = (vcache_lps >= 4u) ? vcache_lps : phys;
    }
    // 3. Symmetric Multi-CCD Non-X3D (9900X 12C -> 16, 9950X / 8945HX 16C -> 20; never < physical_cores)
    else if (topo.l3_group_count >= 2u && !topo.is_asymmetric_vcache) {
        target = std::clamp(phys + phys / 3u, 12u, 20u);
        if (target < phys && phys <= 20u) {
            target = phys;
        }
    }
    // 4. 8-Core Single-CCD AMD 3D V-Cache (5800X3D / 5700X3D / 7800X3D / 9800X3D, >= 64 MB L3)
    else if (topo.is_amd_cpu && topo.l3_group_count == 1u &&
             topo.l3_groups[0].l3_size_bytes >= (64ULL * 1024ULL * 1024ULL) &&
             phys == 8u)
    {
        target = 12u;
    }
    // 5. Homogeneous Single-L3 Non-X3D Intel/AMD (i5-10400F 6C/12T -> 9, 7700X 8C/16T -> 12)
    else {
        target = std::clamp(phys + phys / 2u, 6u, 16u);
    }

    if (target > logi) {
        target = logi;
    }
    if (target < 4u)  target = 4u;
    if (target > 60u) target = 60u;
    return static_cast<int32_t>(target);
}

int32_t parse_zen_spin_mode_env() noexcept {
    wchar_t val[32] = {};
    const DWORD saved_gle = GetLastError();
    SetLastError(ERROR_SUCCESS);
    const DWORD n = GetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", val, static_cast<DWORD>(_countof(val)));
    SetLastError(saved_gle);
    if (n == 0 || n >= _countof(val)) {
        return 0;
    }
    const wchar_t* p = val;
    while (*p == L' ' || *p == L'\t') {
        ++p;
    }
    if (*p == L'\0') {
        return 0;
    }
    if (_wcsicmp(p, L"force") == 0 || _wcsicmp(p, L"always") == 0) {
        return 2;
    }
    if (_wcsicmp(p, L"auto") == 0 ||
        p[0] == L'y' || p[0] == L'Y' || p[0] == L't' || p[0] == L'T')
    {
        return 1;
    }
    if (_wcsicmp(p, L"off") == 0 ||
        p[0] == L'n' || p[0] == L'N' || p[0] == L'f' || p[0] == L'F')
    {
        return 0;
    }
    wchar_t* end = nullptr;
    const long parsed = std::wcstol(p, &end, 10);
    if (end == p) {
        return 0;
    }
    if (parsed >= 2) return 2;
    if (parsed == 1) return 1;
    return 0;
}

bool resolve_zen_spin_enabled(int32_t zen_spin_mode, bool is_amd_cpu) noexcept {
    if (zen_spin_mode >= 2) {
        return true;
    }
    if (zen_spin_mode == 1) {
        return is_amd_cpu;
    }
    return false;
}

bool is_smt_threads_env_present() noexcept {
    wchar_t val[64] = {};
    const DWORD saved_gle = GetLastError();
    SetLastError(ERROR_SUCCESS);
    const DWORD n = GetEnvironmentVariableW(L"MTS_SMT_THREADS", val, static_cast<DWORD>(_countof(val)));
    const DWORD err = GetLastError();
    SetLastError(saved_gle);
    return (n > 0) || (err != ERROR_ENVVAR_NOT_FOUND);
}

SchedulerTopologyPlan compute_scheduler_topology_plan(
    const CpuTopologyInfo& topo,
    bool                   affinity_on,
    bool                   smt_requested,
    int32_t                raw_smt_threads,
    int32_t                belownormal_max_env,
    int32_t                zen_spin_mode,
    bool                   symmetric_ccd_pin,
    bool                   belownormal_lowest) noexcept
{
    SchedulerTopologyPlan plan{};
    plan.is_hybrid_pe       = (topo.is_hybrid_pe && topo.p_core_mask != 0 && topo.e_core_mask != 0);
    plan.symmetric_dual_ccd = (!plan.is_hybrid_pe && !topo.is_asymmetric_vcache && topo.l3_group_count > 1u);

    if (plan.is_hybrid_pe) {
        plan.primary_core_mask = topo.p_core_mask;
        plan.offload_core_mask = topo.e_core_mask;
    } else {
        plan.primary_core_mask = topo.vcache_ccd_mask;
        plan.offload_core_mask = topo.other_ccd_mask;
    }

    if (smt_requested) {
        if (raw_smt_threads > 0) {
            int32_t clamped = raw_smt_threads;
            if (clamped < 4)  clamped = 4;
            if (clamped > 60) clamped = 60;
            plan.effective_smt_threads = clamped;
            plan.smt_is_auto           = false;
        } else {
            const int32_t auto_smt = compute_auto_smt_threads(topo);
            if (auto_smt > 0) {
                plan.effective_smt_threads = auto_smt;
                plan.smt_is_auto           = true;
            }
        }
    }

    if (affinity_on || plan.effective_smt_threads > 0) {
        if (belownormal_max_env > 0) {
            plan.bn_total_cap = (std::max<int32_t>)(2, belownormal_max_env);
        } else if (affinity_on && plan.is_hybrid_pe) {
            const uint32_t e_phys = (topo.e_physical_cores > 0)
                                        ? topo.e_physical_cores
                                        : popcount64(topo.e_core_mask);
            plan.bn_total_cap = static_cast<int32_t>(std::clamp(e_phys, 4u, 8u));
        } else if (affinity_on && plan.offload_core_mask != 0) {
            const uint32_t ccd1_lp = popcount64(plan.offload_core_mask);
            plan.bn_total_cap = (std::max<int32_t>)(2, static_cast<int32_t>(ccd1_lp / 2u));
        } else {
            plan.bn_total_cap = 4;
        }
    }

    if (affinity_on) {
        if (plan.is_hybrid_pe) {
            plan.pin_main_and_abovenormal = true;
            plan.pin_normal_to_primary    = true;
            const uint32_t p_lps = (topo.p_logical_count > 0)
                                       ? topo.p_logical_count
                                       : popcount64(topo.p_core_mask);
            const uint32_t total_threads = (plan.effective_smt_threads > 0)
                                               ? static_cast<uint32_t>(plan.effective_smt_threads)
                                               : ((topo.logical_processors > 0) ? topo.logical_processors : p_lps);
            if (p_lps > 0 && total_threads > p_lps) {
                plan.normal_primary_worker_cap = (p_lps > 1u) ? (p_lps - 1u) : 1u;
            } else {
                plan.normal_primary_worker_cap = 0xFFFFFFFFu;
            }
            plan.demote_excess_short_v314 = false;
            plan.bn_use_lowest_prio       = false;
        } else if (topo.is_asymmetric_vcache && plan.primary_core_mask != 0 && plan.offload_core_mask != 0) {
            const uint32_t vcache_lps      = popcount64(plan.primary_core_mask);
            plan.pin_main_and_abovenormal  = true;
            plan.pin_normal_to_primary     = true;
            plan.normal_primary_worker_cap = (vcache_lps > 1u) ? (vcache_lps - 1u) : 1u;
            plan.demote_excess_short_v314  = true;
            plan.bn_use_lowest_prio        = false;
        } else if (plan.symmetric_dual_ccd) {
            plan.pin_main_and_abovenormal  = symmetric_ccd_pin;
            plan.pin_normal_to_primary     = symmetric_ccd_pin;
            plan.normal_primary_worker_cap = 0xFFFFFFFFu;
            plan.demote_excess_short_v314  = false;
            plan.bn_use_lowest_prio        = false;
        } else {
            plan.pin_main_and_abovenormal  = (plan.primary_core_mask != 0);
            plan.pin_normal_to_primary     = (plan.primary_core_mask != 0);
            plan.normal_primary_worker_cap = 0xFFFFFFFFu;
            plan.demote_excess_short_v314  = false;
            plan.bn_use_lowest_prio        = (plan.offload_core_mask == 0) && belownormal_lowest;
        }
    }

    plan.zen_spin_mode           = zen_spin_mode;
    plan.zen_spin_on             = resolve_zen_spin_enabled(zen_spin_mode, topo.is_amd_cpu);
    plan.zen_spin_auto_gated_off = (zen_spin_mode == 1 && !topo.is_amd_cpu);

    return plan;
}

CpuTopologyInfo query_cpu_topology() {
    CpuTopologyInfo info{};
    query_cpu_vendor(info.cpu_vendor, &info.is_amd_cpu);
    query_cpu_brand(info.cpu_brand);

    // 1. Enumerate physical cores & EfficiencyClass tiers (RelationProcessorCore)
    std::vector<CoreRecord> cores;
    std::vector<CoreEfficiencyEntry> eff_entries;
    {
        DWORD bytes = 0;
        GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &bytes);
        if (bytes > 0) {
            std::vector<uint8_t> buf(bytes);
            if (GetLogicalProcessorInformationEx(
                    RelationProcessorCore,
                    reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()),
                    &bytes)) {
                size_t offset = 0;
                while (offset < bytes) {
                    auto* rec = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + offset);
                    if (rec->Size == 0) break;
                    if (rec->Relationship == RelationProcessorCore) {
                        ++info.physical_cores;
                        uint32_t core_lps   = 0;
                        uint64_t group0_msk = 0;
                        uint16_t primary_g  = (rec->Processor.GroupCount > 0)
                                                  ? rec->Processor.GroupMask[0].Group
                                                  : 0;
                        for (WORD g = 0; g < rec->Processor.GroupCount; ++g) {
                            const GROUP_AFFINITY& ga = rec->Processor.GroupMask[g];
                            const uint64_t m = static_cast<uint64_t>(ga.Mask);
                            const uint32_t c = popcount64(m);
                            info.logical_processors += c;
                            core_lps += c;
                            if (ga.Group == 0) {
                                group0_msk |= m;
                                primary_g   = 0;
                            }
                            cores.push_back(CoreRecord{ga.Group, m});
                        }
                        eff_entries.push_back(CoreEfficiencyEntry{
                            primary_g,
                            rec->Processor.EfficiencyClass,
                            core_lps,
                            (primary_g == 0) ? group0_msk
                                             : ((rec->Processor.GroupCount > 0)
                                                    ? static_cast<uint64_t>(rec->Processor.GroupMask[0].Mask)
                                                    : 0ULL)
                        });
                    }
                    offset += rec->Size;
                }
            }
        }
    }

    classify_hybrid_efficiency_tiers(eff_entries.data(), eff_entries.size(), &info);

    if (info.logical_processors == 0) {
        SYSTEM_INFO si = {};
        GetNativeSystemInfo(&si);
        info.logical_processors = si.dwNumberOfProcessors;
    }

    // 2. Enumerate L3 cache groups (RelationCache, Level == 3)
    {
        DWORD bytes = 0;
        GetLogicalProcessorInformationEx(RelationCache, nullptr, &bytes);
        if (bytes > 0) {
            std::vector<uint8_t> buf(bytes);
            if (GetLogicalProcessorInformationEx(
                    RelationCache,
                    reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()),
                    &bytes)) {
                size_t offset = 0;
                while (offset < bytes) {
                    auto* rec = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + offset);
                    if (rec->Size == 0) break;
                    if (rec->Relationship == RelationCache && rec->Cache.Level == 3 &&
                        info.l3_group_count < kMaxL3Groups) {
                        L3GroupInfo& lg    = info.l3_groups[info.l3_group_count];
                        lg.group_index     = info.l3_group_count;
                        lg.processor_group = rec->Cache.GroupMask.Group;
                        lg.logical_mask    = static_cast<uint64_t>(rec->Cache.GroupMask.Mask);
                        lg.logical_count   = popcount64(lg.logical_mask);
                        lg.l3_size_bytes   = rec->Cache.CacheSize;

                        uint32_t ccount = 0;
                        for (const auto& c : cores) {
                            if (c.group == lg.processor_group && (c.mask & lg.logical_mask) != 0) {
                                ++ccount;
                            }
                        }
                        lg.physical_cores = ccount;
                        ++info.l3_group_count;
                    }
                    offset += rec->Size;
                }
            }
        }
    }

    if (info.l3_group_count > 0) {
        info.cores_per_ccd = info.l3_groups[0].physical_cores;
        uint64_t first_sz  = info.l3_groups[0].l3_size_bytes;
        uint32_t best_idx  = 0;
        uint64_t best_sz   = first_sz;
        for (uint32_t i = 1; i < info.l3_group_count; ++i) {
            if (info.l3_groups[i].l3_size_bytes != first_sz) {
                info.is_asymmetric_vcache = true;
            }
            if (info.l3_groups[i].l3_size_bytes > best_sz) {
                best_sz  = info.l3_groups[i].l3_size_bytes;
                best_idx = i;
            }
        }
        info.vcache_ccd_mask = info.l3_groups[best_idx].logical_mask;
        info.other_ccd_mask  = 0;
        for (uint32_t i = 0; i < info.l3_group_count; ++i) {
            if (i != best_idx) {
                info.other_ccd_mask |= info.l3_groups[i].logical_mask;
            }
        }
    } else {
        info.cores_per_ccd = info.physical_cores;
        if (info.logical_processors > 0 && info.logical_processors < 64) {
            info.vcache_ccd_mask = (1ULL << info.logical_processors) - 1ULL;
        } else {
            info.vcache_ccd_mask = ~0ULL;
        }
        info.other_ccd_mask = 0;
    }

    return info;
}

// Verified RVAs for Stellaris v4.6.2 (9281):
//   0x0384a800 : CPdxTaskPool* g_TaskPool
//   0x02a42708 : uint8_t       g_EnableTaskThreads
//   CPdxTaskPool worker counts:
//     +0x3c8 : AboveNormal workers (prio 2)
//     +0x6c8 : Normal workers      (prio 1)
//     +0x9c8 : BelowNormal workers (prio 0)
StellarisPoolInfo query_stellaris_pool(uintptr_t exe_base) {
    StellarisPoolInfo out{};
    if (!exe_base) {
        return out;
    }

    const volatile uint8_t* enable_ptr = reinterpret_cast<const volatile uint8_t*>(exe_base + 0x02a42708ULL);
    out.enable_task_threads = (*enable_ptr != 0);

    const volatile uintptr_t* pool_slot = reinterpret_cast<const volatile uintptr_t*>(exe_base + 0x0384a800ULL);
    uintptr_t pool = *pool_slot;
    if (pool > 0x10000ULL) {
        out.pool_initialized         = true;
        out.abovenormal_workers      = *reinterpret_cast<const volatile int32_t*>(pool + 0x3c8ULL);
        out.normal_workers           = *reinterpret_cast<const volatile int32_t*>(pool + 0x6c8ULL);
        out.belownormal_workers      = *reinterpret_cast<const volatile int32_t*>(pool + 0x9c8ULL);
        out.parallelfor_participants = out.normal_workers + 1;
    }
    return out;
}

} // namespace mts
