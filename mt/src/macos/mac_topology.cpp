#include "mac_topology.h"

#include <cstdio>
#include <cstring>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#include <sys/types.h>
#endif

namespace mts::mac {

namespace {

constexpr uint64_t kDefaultPL2Bytes = 4ULL * 1024ULL * 1024ULL;
constexpr size_t   kMaxPerfLevels   = 8u;

static bool ascii_ieq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        unsigned char ca = static_cast<unsigned char>(*a++);
        unsigned char cb = static_cast<unsigned char>(*b++);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return *a == '\0' && *b == '\0';
}

#if defined(__APPLE__)
static bool query_sysctl_u64(const char* name, uint64_t* out_val) noexcept {
    if (!name || !out_val) return false;
    uint64_t raw64 = 0;
    size_t len = sizeof(raw64);
    if (::sysctlbyname(name, &raw64, &len, nullptr, 0) != 0) {
        return false;
    }
    if (len == sizeof(uint32_t)) {
        uint32_t v32 = 0;
        std::memcpy(&v32, &raw64, sizeof(v32));
        *out_val = v32;
        return true;
    }
    if (len == sizeof(uint64_t)) {
        *out_val = raw64;
        return true;
    }
    return false;
}

static bool query_sysctl_str(const char* name, char* out_buf, size_t buf_size) noexcept {
    if (!name || !out_buf || buf_size == 0) return false;
    out_buf[0] = '\0';
    size_t len = buf_size - 1;
    if (::sysctlbyname(name, out_buf, &len, nullptr, 0) != 0) {
        out_buf[0] = '\0';
        return false;
    }
    out_buf[len < buf_size ? len : (buf_size - 1)] = '\0';
    return true;
}
#endif

} // namespace

MacCpuTopology mac_classify_perflevels(
    const MacPerfLevelDesc* levels,
    size_t                  level_count,
    uint64_t                total_phys_fallback,
    uint64_t                fallback_l2_bytes,
    uint64_t                cntfrq_hz) noexcept
{
    MacCpuTopology topo{};
    topo.cntfrq_hz = cntfrq_hz ? cntfrq_hz : 24000000ULL;

    uint64_t p_sum   = 0;
    uint64_t e_sum   = 0;
    uint64_t p_l2    = 0;

    if (levels && level_count > 0) {
        const size_t n = (level_count > kMaxPerfLevels) ? kMaxPerfLevels : level_count;
        size_t active_count = 0;
        size_t last_active_idx = 0;
        for (size_t i = 0; i < n; ++i) {
            if (levels[i].physical_cores > 0) {
                ++active_count;
                last_active_idx = i;
            }
        }
        for (size_t i = 0; i < n; ++i) {
            const uint32_t cores = levels[i].physical_cores;
            if (cores == 0) {
                continue;
            }
            const char* name = levels[i].name;
            const bool has_name = (name && name[0] != '\0');
            bool is_efficiency = false;
            if (has_name) {
                // Include BOTH "Super" (M5) and "Performance" clusters in p_cores;
                // only classify "Efficiency" clusters as e_cores.
                is_efficiency = ascii_ieq(name, "Efficiency");
            } else {
                // Legacy nameless fallback: treat the last active level as E-cores when >= 2 active levels exist.
                is_efficiency = (active_count >= 2u && i == last_active_idx);
            }

            if (is_efficiency) {
                e_sum += cores;
            } else {
                p_sum += cores;
                if (p_l2 == 0 && levels[i].l2_bytes > 0) {
                    p_l2 = levels[i].l2_bytes;
                }
            }
        }
    }

    if (p_sum > 0) {
        topo.p_cores = static_cast<uint32_t>(p_sum);
        topo.e_cores = static_cast<uint32_t>(e_sum);
    } else {
        // Fallback for virtualized Apple Silicon VMs or Efficiency-only descriptors
        const uint64_t fb = (total_phys_fallback > 0) ? total_phys_fallback : e_sum;
        topo.p_cores = (fb > 0) ? static_cast<uint32_t>(fb) : 1u;
        topo.e_cores = 0u;
    }

    uint64_t total_phys = total_phys_fallback;
    const uint64_t sum_pe = static_cast<uint64_t>(topo.p_cores) + static_cast<uint64_t>(topo.e_cores);
    if (total_phys < sum_pe) {
        total_phys = sum_pe;
    }
    topo.total_cores = (total_phys > 0) ? static_cast<uint32_t>(total_phys) : 1u;

    if (p_l2 == 0) {
        p_l2 = (fallback_l2_bytes > 0) ? fallback_l2_bytes : kDefaultPL2Bytes;
    }
    topo.p_l2_bytes = p_l2;
    return topo;
}

MacCpuTopology mac_detect_topology() noexcept {
    const uint64_t cntfrq_hz = mac_read_cntfrq_hz();

#if defined(__APPLE__)
    uint64_t total_phys = 0;
    if (!query_sysctl_u64("hw.physicalcpu", &total_phys) || total_phys == 0) {
        query_sysctl_u64("hw.logicalcpu", &total_phys);
    }

    uint64_t nperf = 0;
    const bool has_nperf = query_sysctl_u64("hw.nperflevels", &nperf) && nperf > 0;
    const size_t probe_count = has_nperf
        ? static_cast<size_t>(nperf > kMaxPerfLevels ? kMaxPerfLevels : nperf)
        : 2u;

    char             names[kMaxPerfLevels][64] = {};
    MacPerfLevelDesc levels[kMaxPerfLevels]    = {};
    size_t           found_levels              = 0;

    for (size_t i = 0; i < probe_count; ++i) {
        char key[64] = {};
        uint64_t pcpu = 0;
        std::snprintf(key, sizeof(key), "hw.perflevel%zu.physicalcpu", i);
        if (!query_sysctl_u64(key, &pcpu) || pcpu == 0) {
            continue;
        }
        std::snprintf(key, sizeof(key), "hw.perflevel%zu.name", i);
        query_sysctl_str(key, names[found_levels], sizeof(names[found_levels]));

        uint64_t l2sz = 0;
        std::snprintf(key, sizeof(key), "hw.perflevel%zu.l2cachesize", i);
        query_sysctl_u64(key, &l2sz);

        levels[found_levels].name           = names[found_levels];
        levels[found_levels].physical_cores = static_cast<uint32_t>(pcpu);
        levels[found_levels].l2_bytes       = l2sz;
        ++found_levels;
    }

    uint64_t fallback_l2 = 0;
    if (!query_sysctl_u64("hw.perflevel0.l2cachesize", &fallback_l2) || fallback_l2 == 0) {
        query_sysctl_u64("hw.l2cachesize", &fallback_l2);
    }

    return mac_classify_perflevels(levels, found_levels, total_phys, fallback_l2, cntfrq_hz);
#else
    return mac_classify_perflevels(nullptr, 0, 1u, kDefaultPL2Bytes, cntfrq_hz);
#endif
}

} // namespace mts::mac
