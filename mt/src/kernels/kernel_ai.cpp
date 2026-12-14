#include "../opt_ai.h"
#include "../pal/pal_env.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <vector>

namespace mts {

#include "ai_kernel.inl"

size_t get_ai_verify_table(const AiHookVerifyEntry** out_entries) {
    if (out_entries) *out_entries = nullptr;
    return 0;
}

AiStatsSnapshot get_opt_ai_stats() {
    return AiStatsSnapshot{};
}

OptModuleResult init_opt_ai(const MtContext& /*ctx*/) {
    OptModuleResult res{};
    res.name = "opt_ai";
    std::snprintf(res.summary, sizeof(res.summary), "disabled (Phase 1 kernel build)");
    return res;
}

void shutdown_opt_ai(bool /*process_terminating*/) {}

void append_opt_ai_json(char* buf, size_t buf_cap, size_t* pos) {
    mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
}

} // namespace mts
