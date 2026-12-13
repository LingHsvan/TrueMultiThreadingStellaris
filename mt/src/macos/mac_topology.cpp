#include "mac_topology.h"

#include <cstring>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#include <sys/types.h>
#endif

namespace mts::mac {

namespace {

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
#endif

} // namespace

MacCpuTopology mac_detect_topology() noexcept {
    MacCpuTopology topo{};
    topo.cntfrq_hz = mac_read_cntfrq_hz();

#if defined(__APPLE__)
    uint64_t total_phys = 0;
    uint64_t p_phys     = 0;
    uint64_t e_phys     = 0;
    uint64_t p_l2       = 0;

    if (!query_sysctl_u64("hw.physicalcpu", &total_phys) || total_phys == 0) {
        query_sysctl_u64("hw.logicalcpu", &total_phys);
    }

    const bool has_p = query_sysctl_u64("hw.perflevel0.physicalcpu", &p_phys) && p_phys > 0;
    const bool has_e = query_sysctl_u64("hw.perflevel1.physicalcpu", &e_phys);

    if (has_p) {
        topo.p_cores = static_cast<uint32_t>(p_phys);
        topo.e_cores = has_e ? static_cast<uint32_t>(e_phys) : 0u;
    } else {
        // Fallback for virtualized Apple Silicon VMs without perflevel0 sysctl nodes
        topo.p_cores = (total_phys > 0) ? static_cast<uint32_t>(total_phys) : 1u;
        topo.e_cores = 0u;
    }

    if (total_phys == 0) {
        total_phys = static_cast<uint64_t>(topo.p_cores) + static_cast<uint64_t>(topo.e_cores);
    }
    if (total_phys < static_cast<uint64_t>(topo.p_cores) + static_cast<uint64_t>(topo.e_cores)) {
        total_phys = static_cast<uint64_t>(topo.p_cores) + static_cast<uint64_t>(topo.e_cores);
    }
    topo.total_cores = (total_phys > 0) ? static_cast<uint32_t>(total_phys) : 1u;

    if (!query_sysctl_u64("hw.perflevel0.l2cachesize", &p_l2) || p_l2 == 0) {
        if (!query_sysctl_u64("hw.l2cachesize", &p_l2) || p_l2 == 0) {
            p_l2 = 4ULL * 1024ULL * 1024ULL;
        }
    }
    topo.p_l2_bytes = p_l2;
#else
    topo.total_cores = 1u;
    topo.p_cores     = 1u;
    topo.e_cores     = 0u;
    topo.p_l2_bytes  = 4ULL * 1024ULL * 1024ULL;
#endif

    return topo;
}

} // namespace mts::mac
