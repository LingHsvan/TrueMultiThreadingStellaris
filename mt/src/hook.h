#pragma once

#include "pal/pal_platform.h"

#include <cstddef>
#include <cstdint>

namespace mts {

enum class HookStatus : int {
    Ok = 0,
    SignatureMismatch,
    DecodeFailed,
    ShortBranchInPrologue,
    RetInPrologue,
    NearAllocFailed,
    RelocationOutOfRange,
    ProtectFailed,
    InvalidArg,
    PoolExhausted,
    SkippedInner,
    AlreadyHooked,
    UnalignedTarget,
    UnsupportedPcRel
};

const char* hook_status_str(HookStatus s);

struct HookRecord {
    uintptr_t  target_addr      = 0;
    uintptr_t  entry_stub_addr  = 0;
    uintptr_t  trampoline_addr  = 0;
    uint32_t   stolen_len       = 0;
    uint32_t   hook_id          = 0;
    bool       installed        = false;
    bool       used_14byte_jmp  = false;
    uint8_t    orig_bytes[32]   = {};
    HookStatus status           = HookStatus::InvalidArg;
};

struct DecodedInsn {
    uint32_t len            = 0;
    bool     valid          = false;
    bool     is_rip_rel     = false; // ModRM mod==00 && rm==5
    bool     is_rel32_br    = false; // E8 / E9 / 0F 8x rel32
    bool     is_short_br    = false; // 7x / EB / E0..E3
    bool     is_ret         = false; // C2 / C3 / CA / CB
    uint32_t disp_offset    = 0;     // Offset of 4-byte disp32 or rel32 within instruction
};

// Decode length and relocation metadata of a single x86-64 instruction.
DecodedInsn decode_x64_insn(const uint8_t* code, size_t max_len);

// Initialize trampoline memory allocator near `near_base` (typically module base of target EXE).
bool hook_engine_init(uintptr_t near_base);

// Install a timing-stub hook (used by probe telemetry).
HookStatus hook_install_timing(
    uintptr_t      target_addr,
    uint32_t       hook_id,
    uintptr_t      enter_thunk_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record);

// Install a standard C/C++ raw detour hook (jumps directly to `detour_addr`).
HookStatus hook_install_raw(
    uintptr_t      target_addr,
    uintptr_t      detour_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record);

// Remove a previously installed hook (restores original bytes and flushes I-cache).
bool hook_uninstall(HookRecord* record);

#ifdef _WIN32
// Patch a single IAT entry in `module_base` importing `dll_name`!func_name.
bool iat_patch(
    HMODULE     module_base,
    const char* dll_name,
    const char* func_name,
    void*       new_fn,
    void**      out_orig_fn);
#endif

} // namespace mts
