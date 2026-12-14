#include "topology.h"
#include "pal/pal_env.h"

#include <cstdio>
#include <cstring>
#include <sys/sysctl.h>
#include <sys/types.h>

namespace mts {

namespace {

static bool sysctl_u64(const char* key, uint64_t* out) noexcept {
    if (!key || !out) return false;
    uint64_t v64 = 0;
    size_t len = sizeof(v64);
    if (sysctlbyname(key, &v64, &len, nullptr, 0) == 0) {
        if (len == 8) {
            *out = v64;
            return true;
        }
        if (len == 4) {
            uint32_t v32 = 0;
            std::memcpy(&v32, &v64, sizeof(v32));
            *out = static_cast<uint64_t>(v32);
            return true;
        }
    }
    uint32_t v32 = 0;
    len = sizeof(v32);
    if (sysctlbyname(key, &v32, &len, nullptr, 0) == 0 && len == 4) {
        *out = static_cast<uint64_t>(v32);
        return true;
    }
    return false;
}

static bool sysctl_str(const char* key, char* out, size_t out_cap) noexcept {
    if (!key || !out || out_cap == 0) return false;
    out[0] = '\0';
    size_t len = out_cap - 1;
    if (sysctlbyname(key, out, &len, nullptr, 0) != 0) {
        out[0] = '\0';
        return false;
    }
    out[out_cap - 1] = '\0';
    return true;
}

} // namespace

CpuTopologyInfo query_cpu_topology() {
    CpuTopologyInfo info{};
    std::snprintf(info.cpu_vendor, sizeof(info.cpu_vendor), "Apple");
    info.is_amd_cpu = false;
    sysctl_str("machdep.cpu.brand_string", info.cpu_brand, sizeof(info.cpu_brand));
    if (info.cpu_brand[0] == '\0') {
        std::snprintf(info.cpu_brand, sizeof(info.cpu_brand), "Apple Silicon ARM64");
    }

    uint64_t cl = 128;
    if (sysctl_u64("hw.cachelinesize", &cl) && cl > 0) {
        info.cacheline_size = static_cast<uint32_t>(cl);
    } else {
        info.cacheline_size = 128u;
    }

    uint64_t ps = 16384;
    if (sysctl_u64("hw.pagesize", &ps) && ps > 0) {
        info.page_size = static_cast<uint32_t>(ps);
    } else {
        info.page_size = 16384u;
    }

    uint64_t nperf = 0;
    sysctl_u64("hw.nperflevels", &nperf);

    uint32_t total_phys = 0;
    uint32_t total_log  = 0;
    uint32_t perf_sum   = 0;
    uint32_t eff_sum    = 0;
    uint64_t perf_mask  = 0;
    uint64_t eff_mask   = 0;
    uint32_t bit_cursor = 0;

    for (uint64_t i = 0; i < nperf && info.l3_group_count < kMaxL3Groups; ++i) {
        char key[64] = {};
        char name[64] = {};
        std::snprintf(key, sizeof(key), "hw.perflevel%llu.name", static_cast<unsigned long long>(i));
        sysctl_str(key, name, sizeof(name));

        uint64_t pcpu = 0;
        uint64_t lcpu = 0;
        uint64_t l2sz = 0;
        std::snprintf(key, sizeof(key), "hw.perflevel%llu.physicalcpu", static_cast<unsigned long long>(i));
        sysctl_u64(key, &pcpu);
        std::snprintf(key, sizeof(key), "hw.perflevel%llu.logicalcpu", static_cast<unsigned long long>(i));
        sysctl_u64(key, &lcpu);
        if (lcpu == 0) lcpu = pcpu;
        std::snprintf(key, sizeof(key), "hw.perflevel%llu.l2cachesize", static_cast<unsigned long long>(i));
        sysctl_u64(key, &l2sz);

        uint64_t cluster_mask = 0;
        for (uint64_t b = 0; b < lcpu && bit_cursor < 64u; ++b, ++bit_cursor) {
            cluster_mask |= (1ULL << bit_cursor);
        }

        L3GroupInfo& grp   = info.l3_groups[info.l3_group_count++];
        grp.group_index    = static_cast<uint32_t>(i);
        grp.processor_group = 0;
        grp.logical_mask   = cluster_mask;
        grp.logical_count  = static_cast<uint32_t>(lcpu);
        grp.physical_cores = static_cast<uint32_t>(pcpu);
        grp.l3_size_bytes  = l2sz;

        total_phys += static_cast<uint32_t>(pcpu);
        total_log  += static_cast<uint32_t>(lcpu);

        // Include BOTH "Super" (M5) and "Performance" clusters; exclude only "Efficiency".
        if (mts_ascii_ieq(name, "Efficiency")) {
            eff_sum  += static_cast<uint32_t>(pcpu);
            eff_mask |= cluster_mask;
        } else {
            perf_sum  += static_cast<uint32_t>(pcpu);
            perf_mask |= cluster_mask;
        }
    }

    if (total_phys == 0) {
        uint64_t pcpu = 0, lcpu = 0;
        sysctl_u64("hw.physicalcpu", &pcpu);
        sysctl_u64("hw.logicalcpu", &lcpu);
        total_phys = static_cast<uint32_t>(pcpu ? pcpu : 1);
        total_log  = static_cast<uint32_t>(lcpu ? lcpu : total_phys);
        perf_sum   = total_phys;
        perf_mask  = (total_log < 64u) ? ((1ULL << total_log) - 1ULL) : ~0ULL;
    }

    info.physical_cores       = total_phys;
    info.logical_processors   = total_log;
    info.perf_cores           = perf_sum;
    info.efficiency_cores     = eff_sum;
    info.cores_per_ccd        = perf_sum ? perf_sum : total_phys;
    info.is_asymmetric_vcache = false;
    info.vcache_ccd_mask      = perf_mask;
    info.other_ccd_mask       = eff_mask;
    return info;
}

StellarisPoolInfo query_stellaris_pool(uintptr_t /*exe_base*/) {
    return StellarisPoolInfo{};
}

} // namespace mts
