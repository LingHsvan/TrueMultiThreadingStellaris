#pragma once
#include "mac_module.h"
#include <cstddef>
#include <cstdint>

namespace mts::mac {

enum class MacHookStatus : int {
    Ok = 0,
    InvalidArg,
    UnalignedAddress,
    UnmappedTarget,
    SignatureMismatch,
    AlreadyHooked,
    RangeOverlap,
    UnsupportedStolenInsn,
    NearSlabExhausted,
    BranchOutOfRange,
    VmAllocateFailed,
    VmProtectFailed,
    VmRemapFailed
};

const char* mac_hook_status_str(MacHookStatus status) noexcept;

struct MacHookStats {
    uint32_t detours_active;
    uint32_t patches_active;
    uint32_t slabs_allocated;
    uint32_t pages_remapped;
};

// Initialize near-slab allocator anchor (`exe_base`) and optional diagnostic logger.
bool mac_hook_init(uintptr_t exe_base, MacLogFn log_fn = nullptr) noexcept;

// Configure or replace the hook engine logger.
void mac_hook_set_logger(MacLogFn log_fn) noexcept;

// Install a 4-byte `B imm26` inline detour on an ARM64 function prologue via zero-entitlement
// `16 KiB` anonymous page copy + `RW -> RX` + `mach_vm_remap(VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE)`.
// Matches `MacInstallDetourFn` in `mac_module.h`.
bool mac_install_detour(
    const char* name,
    uintptr_t target_addr,
    const uint8_t expected_sig[12],
    void* detour_fn,
    void** out_orig_trampoline);

// Detailed status variant of `mac_install_detour` for unit-test diagnostics.
MacHookStatus mac_install_detour_ex(
    const char* name,
    uintptr_t target_addr,
    const uint8_t expected_sig[12],
    void* detour_fn,
    void** out_orig_trampoline) noexcept;

// Apply a verified machine-code patch across one or more `16 KiB` pages via W^X `mach_vm_remap`.
// Matches `MacApplyPatchFn` in `mac_module.h`.
bool mac_apply_patch(
    const char* name,
    uintptr_t target_addr,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t byte_len);

// Detailed status variant of `mac_apply_patch` for unit-test diagnostics.
MacHookStatus mac_apply_patch_ex(
    const char* name,
    uintptr_t target_addr,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t byte_len) noexcept;

// Copy `code_bytes` (`byte_len` bytes, 4-byte aligned) into a near executable RX slab
// within +-120 MiB of `near_addr` and flush I-cache. Returns RX pointer or nullptr.
void* mac_alloc_near_code(uintptr_t near_addr, const void* code_bytes, size_t byte_len) noexcept;

// Query whether `[addr, addr + byte_len)` overlaps any active detour or patch.
bool mac_is_range_hooked(uintptr_t addr, size_t byte_len = 4) noexcept;

// Query current hook engine statistics.
MacHookStats mac_hook_get_stats() noexcept;

// Uninstall a single active detour or patch at exact `target_addr`.
bool mac_uninstall_hook(uintptr_t target_addr) noexcept;

struct MacHookTxMark {
    uint32_t detour_mark = 0;
    uint32_t patch_mark  = 0;
};

// Capture current active detour/patch watermarks and roll back everything installed after `mark` in reverse LIFO order.
MacHookTxMark mac_hook_tx_begin() noexcept;
void          mac_hook_tx_rollback(MacHookTxMark mark) noexcept;

// Restore original bytes for all active detours and patches in reverse order.
void mac_uninstall_all_hooks() noexcept;

// Relocate a single stolen 4-byte A64 instruction from `orig_pc` into `out_insns` placed at `tramp_pc`,
// including the trailing return branch to `orig_pc + 4`.
// `out_insns` must have space for at least 16 `uint32_t` words.
// Rejects `RET*`, `BR*`, `BLR*`, `PAC*`/`AUT*`, trap/exception instructions, and unallocated encodings.
bool mac_relocate_arm64_insn(
    uint32_t insn,
    uintptr_t orig_pc,
    uintptr_t tramp_pc,
    uint32_t* out_insns,
    size_t* out_word_count) noexcept;

// Bounds-checked Mach-O 64-bit `LC_UUID` extractor.
bool mac_extract_macho_uuid(const void* mach_header_64_ptr, uint8_t out_uuid[16]) noexcept;

// Scan `_dyld_image_count()` for the `MH_MAGIC_64` + `MH_EXECUTE` main executable image
// (never assuming dyld index 0 under `DYLD_INSERT_LIBRARIES`) and extract its base & `LC_UUID`.
bool mac_find_main_executable(
    uintptr_t* out_exe_base,
    uint8_t out_uuid[16],
    const char** out_image_path = nullptr) noexcept;

} // namespace mts::mac
