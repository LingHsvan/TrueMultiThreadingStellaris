#pragma once
#include <cstddef>
#include <cstdint>

namespace mts::mac {

inline constexpr uint8_t kStellarisV462Arm64Uuid[16] = {
    0x71, 0x87, 0x79, 0x1D, 0x52, 0x27, 0x3B, 0x7C,
    0xA4, 0xD1, 0xE3, 0x97, 0x60, 0xED, 0x1D, 0xA2
};
inline constexpr size_t kAppleCacheLine = 128;
inline constexpr size_t kApplePageSize  = 16384; // 0x4000

using MacLogFn = void (*)(const char* fmt, ...);

using MacInstallDetourFn = bool (*)(
    const char* name,
    uintptr_t target_addr,
    const uint8_t expected_sig[12],
    void* detour_fn,
    void** out_orig_trampoline);

using MacApplyPatchFn = bool (*)(
    const char* name,
    uintptr_t target_addr,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t byte_len);

using MacUninstallHookFn = bool (*)(uintptr_t target_addr);

struct MacCpuTopology {
    uint32_t total_cores;
    uint32_t p_cores;
    uint32_t e_cores;
    uint64_t p_l2_bytes;
    uint64_t cntfrq_hz;
};

struct MacContext {
    uintptr_t           exe_base;
    MacCpuTopology      topo;
    MacLogFn            log_fn;
    MacInstallDetourFn  install_detour;
    MacApplyPatchFn     apply_patch;
    MacUninstallHookFn  uninstall_hook = nullptr;
};

struct MacModuleStatus {
    const char* name;
    bool        enabled;
    bool        installed;
    uint32_t    hooks_ok;
    uint32_t    hooks_failed;
    char        detail[256];
};

bool mac_env_bool(const char* name, bool default_val);
int  mac_env_int(const char* name, int default_val);

} // namespace mts::mac
