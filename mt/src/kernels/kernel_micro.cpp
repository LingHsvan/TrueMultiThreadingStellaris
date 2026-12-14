#include "../opt_micro.h"

#include <cmath>
#include <cstdio>

namespace mts {

#include "micro_kernel.inl"

size_t get_micro_verify_table(const MicroHookVerifyEntry** out_entries) {
    if (out_entries) *out_entries = nullptr;
    return 0;
}

MicroStatsSnapshot get_opt_micro_stats() {
    return MicroStatsSnapshot{};
}

OptModuleResult init_opt_micro(const MtContext& /*ctx*/) {
    OptModuleResult res{};
    res.name = "micro";
    std::snprintf(res.summary, sizeof(res.summary), "disabled (Phase 1 kernel build)");
    return res;
}

void shutdown_opt_micro(bool /*process_terminating*/) {}

void append_opt_micro_json(char* buf, size_t buf_cap, size_t* pos) {
    mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
}

} // namespace mts
