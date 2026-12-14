#include "mac_hook.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#if defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#endif

namespace mts::mac {

const char* mac_hook_status_str(MacHookStatus status) noexcept {
    switch (status) {
        case MacHookStatus::Ok:                    return "ok";
        case MacHookStatus::InvalidArg:            return "invalid_arg";
        case MacHookStatus::UnalignedAddress:      return "unaligned_address";
        case MacHookStatus::UnmappedTarget:        return "unmapped_target";
        case MacHookStatus::SignatureMismatch:     return "signature_mismatch";
        case MacHookStatus::AlreadyHooked:         return "already_hooked";
        case MacHookStatus::RangeOverlap:          return "range_overlap";
        case MacHookStatus::UnsupportedStolenInsn: return "unsupported_stolen_insn";
        case MacHookStatus::NearSlabExhausted:     return "near_slab_exhausted";
        case MacHookStatus::BranchOutOfRange:      return "branch_out_of_range";
        case MacHookStatus::VmAllocateFailed:      return "vm_allocate_failed";
        case MacHookStatus::VmProtectFailed:       return "vm_protect_failed";
        case MacHookStatus::VmRemapFailed:         return "vm_remap_failed";
        default:                                   return "unknown";
    }
}

namespace {

constexpr uintptr_t kPageMask        = ~(static_cast<uintptr_t>(kApplePageSize) - 1ULL); // ~0x3FFFULL
constexpr int64_t   kMaxNearSlabDist = 120LL * 1024LL * 1024LL; // +-120 MiB (< +-128 MiB B imm26 limit)
constexpr int64_t   kMaxBImm26Neg    = -(1LL << 27);            // -134,217,728
constexpr int64_t   kMaxBImm26Pos    = (1LL << 27) - 4LL;       // +134,217,724
constexpr uintptr_t kMinUserVaArm64  = 0x0000000100000000ULL;   // Above 4 GiB __PAGEZERO

constexpr size_t    kMaxSlabs        = 32;
constexpr size_t    kHookSlotBytes   = 64;  // 16B entry stub + 48B relocated orig trampoline
constexpr size_t    kMaxDetours      = 512;
constexpr size_t    kMaxPatches      = 256;
constexpr size_t    kInlinePatchCap  = 128;

constexpr uint32_t  kA64InsnNop      = 0xD503201Fu;
constexpr uint32_t  kA64InsnBtiC     = 0xD503245Fu;
constexpr uint32_t  kA64InsnBrk0     = 0xD4200000u;

struct NearTrampolineSlab {
    uintptr_t rx_base                 = 0;
    size_t    used                    = 0;
    uint8_t   shadow[kApplePageSize]  = {};
};

struct DetourEntry {
    char      name[64]    = {};
    uintptr_t target_addr = 0;
    uintptr_t stub_addr   = 0;
    uintptr_t tramp_addr  = 0;
    uint32_t  orig_insn   = 0;
    uint32_t  install_seq = 0;
    bool      active      = false;
};

struct PatchEntry {
    char      name[64]                    = {};
    uintptr_t target_addr                 = 0;
    size_t    byte_len                    = 0;
    uint8_t   inline_orig[kInlinePatchCap] = {};
    uint8_t*  heap_orig                   = nullptr;
    uint32_t  install_seq                 = 0;
    bool      active                      = false;

    const uint8_t* orig_data() const noexcept {
        return heap_orig ? heap_orig : inline_orig;
    }
};

#if defined(__APPLE__)
pthread_mutex_t    g_hook_mutex              = PTHREAD_MUTEX_INITIALIZER;
#endif
uintptr_t          g_anchor_base             = 0;
MacLogFn           g_log_fn                  = nullptr;
NearTrampolineSlab g_slabs[kMaxSlabs]        = {};
size_t             g_slab_count              = 0;
DetourEntry        g_detours[kMaxDetours]    = {};
size_t             g_detour_count            = 0;
PatchEntry         g_patches[kMaxPatches]    = {};
size_t             g_patch_count             = 0;
uint32_t           g_install_seq_counter     = 0;
uint32_t           g_pages_remapped          = 0;

__attribute__((format(printf, 1, 2)))
static void hook_logf(const char* fmt, ...) noexcept {
    MacLogFn fn = g_log_fn;
    if (!fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fn("%s", buf);
}

static void copy_label(char (&dst)[64], const char* src) noexcept {
    const char* s = (src && src[0] != '\0') ? src : "unnamed";
    std::snprintf(dst, sizeof(dst), "%s", s);
}

static bool ranges_overlap(uintptr_t a_start, size_t a_len, uintptr_t b_start, size_t b_len) noexcept {
    if (a_len == 0 || b_len == 0) return false;
    const uintptr_t a_end = a_start + a_len;
    const uintptr_t b_end = b_start + b_len;
    return (a_start < b_end) && (b_start < a_end);
}

static bool encode_b_imm26(uintptr_t from_pc, uintptr_t to_pc, uint32_t* out_insn) noexcept {
    if (((from_pc | to_pc) & 3ULL) != 0) return false;
    const int64_t delta = static_cast<int64_t>(to_pc) - static_cast<int64_t>(from_pc);
    if (delta < kMaxBImm26Neg || delta > kMaxBImm26Pos) {
        return false;
    }
    *out_insn = 0x14000000u | (static_cast<uint32_t>(delta >> 2) & 0x03FFFFFFu);
    return true;
}

static void emit_mov64(uint32_t rd, uint64_t val, uint32_t* out, size_t& n) noexcept {
    const uint32_t reg = rd & 0x1Fu;
    out[n++] = 0xD2800000u | (static_cast<uint32_t>(val & 0xFFFFULL) << 5) | reg;
    if ((val >> 16) & 0xFFFFULL) {
        out[n++] = 0xF2A00000u | (static_cast<uint32_t>((val >> 16) & 0xFFFFULL) << 5) | reg;
    }
    if ((val >> 32) & 0xFFFFULL) {
        out[n++] = 0xF2C00000u | (static_cast<uint32_t>((val >> 32) & 0xFFFFULL) << 5) | reg;
    }
    if ((val >> 48) & 0xFFFFULL) {
        out[n++] = 0xF2E00000u | (static_cast<uint32_t>((val >> 48) & 0xFFFFULL) << 5) | reg;
    }
}

// Emit an unconditional branch to `target_pc` from `tramp_base + n * 4`.
// Uses a single register-free `B imm26` whenever `target_pc` is within +-128 MiB;
// falls back to `LDR Xscratch, #lit; BR Xscratch; .quad target_pc` (8-byte aligned literal) otherwise.
static void emit_jump(
    uintptr_t tramp_base,
    uintptr_t target_pc,
    uint32_t scratch_reg,
    uint32_t* out,
    size_t& n) noexcept
{
    const uintptr_t cur_pc = tramp_base + (n * 4ULL);
    uint32_t near_b = 0;
    if (encode_b_imm26(cur_pc, target_pc, &near_b)) {
        out[n++] = near_b;
        return;
    }

    const uint32_t reg = scratch_reg & 0x1Fu;
    if (((cur_pc + 8ULL) & 7ULL) == 0) {
        // Literal at cur_pc + 8 is naturally 8-byte aligned
        out[n++] = 0x58000040u | reg; // LDR Xreg, #8
        out[n++] = 0xD61F0000u | (reg << 5); // BR Xreg
    } else {
        // Pad with 1 trap word so literal at cur_pc + 12 is naturally 8-byte aligned
        out[n++] = 0x58000060u | reg; // LDR Xreg, #12
        out[n++] = 0xD61F0000u | (reg << 5); // BR Xreg
        out[n++] = kA64InsnBrk0;
    }
    const uint64_t addr64 = static_cast<uint64_t>(target_pc);
    out[n++] = static_cast<uint32_t>(addr64 & 0xFFFFFFFFULL);
    out[n++] = static_cast<uint32_t>(addr64 >> 32);
}

#if defined(__APPLE__)

static bool query_page_protection(uintptr_t page_base, vm_prot_t* out_prot) noexcept {
    mach_vm_address_t reg_addr = static_cast<mach_vm_address_t>(page_base);
    mach_vm_size_t reg_size = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj_name = MACH_PORT_NULL;

    const kern_return_t kr = mach_vm_region(
        mach_task_self(),
        &reg_addr,
        &reg_size,
        VM_REGION_BASIC_INFO_64,
        reinterpret_cast<vm_region_info_t>(&info),
        &count,
        &obj_name);
    if (obj_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), obj_name);
    }
    if (kr != KERN_SUCCESS) {
        return false;
    }
    if (reg_addr > page_base || (page_base + kApplePageSize) > (reg_addr + reg_size)) {
        return false;
    }
    if ((info.protection & VM_PROT_READ) == 0) {
        return false;
    }
    if (out_prot) {
        *out_prot = info.protection;
    }
    return true;
}

static bool is_range_readable(uintptr_t addr, size_t byte_len) noexcept {
    if (byte_len == 0) return false;
    const uintptr_t end_addr = addr + byte_len;
    if (end_addr < addr) return false;

    for (uintptr_t page = addr & kPageMask; page < end_addr; page += kApplePageSize) {
        if (!query_page_protection(page, nullptr)) {
            return false;
        }
    }
    return true;
}

// Zero-entitlement W^X page replacement:
// 1. Allocates a fresh anonymous 16 KiB page (RW).
// 2. Copies the CURRENTLY MAPPED 16 KiB page from `page_base` (preserving all prior hooks on the same page).
// 3. Writes `[page_off, page_off + chunk_len)` into the anonymous page while RW.
// 4. Transitions the anonymous page to target W^X protection (`VM_PROT_READ | VM_PROT_EXECUTE` for code).
// 5. Atomically remaps it over `page_base` via `mach_vm_remap(..., VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, ...)`.
// 6. Deallocates the temporary VA alias and invalidates I-cache.
static MacHookStatus remap_single_page(
    uintptr_t page_base,
    size_t page_off,
    const uint8_t* patch_bytes,
    size_t chunk_len,
    vm_prot_t desired_prot) noexcept
{
    mach_vm_address_t tmp_page = 0;
    kern_return_t kr = mach_vm_allocate(
        mach_task_self(),
        &tmp_page,
        kApplePageSize,
        VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS || tmp_page == 0) {
        return MacHookStatus::VmAllocateFailed;
    }

    std::memcpy(
        reinterpret_cast<void*>(tmp_page),
        reinterpret_cast<const void*>(page_base),
        kApplePageSize);
    std::memcpy(
        reinterpret_cast<uint8_t*>(tmp_page) + page_off,
        patch_bytes,
        chunk_len);

    // Enforce strict W^X: never request WRITE + EXECUTE together.
    vm_prot_t final_prot = VM_PROT_READ | VM_PROT_EXECUTE;
    if ((desired_prot & VM_PROT_EXECUTE) == 0) {
        final_prot = desired_prot & (VM_PROT_READ | VM_PROT_WRITE);
        if (final_prot == 0) final_prot = VM_PROT_READ;
    }

    kr = mach_vm_protect(
        mach_task_self(),
        tmp_page,
        kApplePageSize,
        FALSE,
        final_prot);
    if (kr != KERN_SUCCESS) {
        mach_vm_deallocate(mach_task_self(), tmp_page, kApplePageSize);
        return MacHookStatus::VmProtectFailed;
    }

    mach_vm_address_t dst_page = static_cast<mach_vm_address_t>(page_base);
    vm_prot_t cur_prot = 0;
    vm_prot_t max_prot = 0;
    kr = mach_vm_remap(
        mach_task_self(),
        &dst_page,
        kApplePageSize,
        0,
        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
        mach_task_self(),
        tmp_page,
        FALSE,
        &cur_prot,
        &max_prot,
        VM_INHERIT_NONE);

    mach_vm_deallocate(mach_task_self(), tmp_page, kApplePageSize);

    if (kr != KERN_SUCCESS || dst_page != static_cast<mach_vm_address_t>(page_base)) {
        return MacHookStatus::VmRemapFailed;
    }

    if ((cur_prot & final_prot) != final_prot) {
        kr = mach_vm_protect(mach_task_self(), dst_page, kApplePageSize, FALSE, final_prot);
        if (kr != KERN_SUCCESS) {
            return MacHookStatus::VmProtectFailed;
        }
    }

    if ((final_prot & VM_PROT_EXECUTE) != 0) {
        sys_icache_invalidate(reinterpret_cast<void*>(page_base), kApplePageSize);
    }

    ++g_pages_remapped;
    return MacHookStatus::Ok;
}

static MacHookStatus remap_write_range(uintptr_t dst_addr, const uint8_t* src_bytes, size_t byte_len) noexcept {
    uintptr_t cur_addr = dst_addr;
    const uint8_t* cur_src = src_bytes;
    size_t remaining = byte_len;

    while (remaining > 0) {
        const uintptr_t page_base = cur_addr & kPageMask;
        const size_t page_off     = static_cast<size_t>(cur_addr - page_base);
        const size_t chunk_len    = std::min(remaining, kApplePageSize - page_off);

        vm_prot_t orig_prot = VM_PROT_READ | VM_PROT_EXECUTE;
        if (!query_page_protection(page_base, &orig_prot)) {
            return MacHookStatus::UnmappedTarget;
        }

        const MacHookStatus st = remap_single_page(page_base, page_off, cur_src, chunk_len, orig_prot);
        if (st != MacHookStatus::Ok) {
            return st;
        }

        cur_addr  += chunk_len;
        cur_src   += chunk_len;
        remaining -= chunk_len;
    }
    return MacHookStatus::Ok;
}

// Publish `slab.shadow` to `slab.rx_base` atomically via W^X `mach_vm_remap` so concurrent
// threads executing earlier trampolines on the same slab never encounter an `RW` fault window.
static MacHookStatus publish_slab_shadow(const NearTrampolineSlab& slab) noexcept {
    mach_vm_address_t tmp_page = 0;
    kern_return_t kr = mach_vm_allocate(
        mach_task_self(),
        &tmp_page,
        kApplePageSize,
        VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS || tmp_page == 0) {
        return MacHookStatus::VmAllocateFailed;
    }

    std::memcpy(reinterpret_cast<void*>(tmp_page), slab.shadow, kApplePageSize);

    kr = mach_vm_protect(
        mach_task_self(),
        tmp_page,
        kApplePageSize,
        FALSE,
        VM_PROT_READ | VM_PROT_EXECUTE);
    if (kr != KERN_SUCCESS) {
        mach_vm_deallocate(mach_task_self(), tmp_page, kApplePageSize);
        return MacHookStatus::VmProtectFailed;
    }

    mach_vm_address_t dst_page = static_cast<mach_vm_address_t>(slab.rx_base);
    vm_prot_t cur_prot = 0;
    vm_prot_t max_prot = 0;
    kr = mach_vm_remap(
        mach_task_self(),
        &dst_page,
        kApplePageSize,
        0,
        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
        mach_task_self(),
        tmp_page,
        FALSE,
        &cur_prot,
        &max_prot,
        VM_INHERIT_NONE);

    mach_vm_deallocate(mach_task_self(), tmp_page, kApplePageSize);

    if (kr != KERN_SUCCESS || dst_page != static_cast<mach_vm_address_t>(slab.rx_base)) {
        return MacHookStatus::VmRemapFailed;
    }

    sys_icache_invalidate(reinterpret_cast<void*>(slab.rx_base), kApplePageSize);
    return MacHookStatus::Ok;
}

static bool slab_within_near_range(uintptr_t slab_base, uintptr_t target_addr) noexcept {
    const int64_t d0 = static_cast<int64_t>(slab_base) - static_cast<int64_t>(target_addr);
    const int64_t d1 = static_cast<int64_t>(slab_base + kApplePageSize) - static_cast<int64_t>(target_addr);
    return (d0 >= -kMaxNearSlabDist && d0 <= kMaxNearSlabDist) &&
           (d1 >= -kMaxNearSlabDist && d1 <= kMaxNearSlabDist);
}

static uintptr_t try_alloc_fixed_slab_range(
    uintptr_t start_va,
    uintptr_t end_va,
    intptr_t step,
    uintptr_t target_addr) noexcept
{
    if (step == 0) return 0;
    uintptr_t cand = start_va & kPageMask;
    for (;;) {
        if (cand >= kMinUserVaArm64 && slab_within_near_range(cand, target_addr)) {
            mach_vm_address_t addr = static_cast<mach_vm_address_t>(cand);
            // VM_FLAGS_FIXED without VM_FLAGS_OVERWRITE succeeds ONLY if [cand, cand+16KB) is free.
            const kern_return_t kr = mach_vm_allocate(
                mach_task_self(),
                &addr,
                kApplePageSize,
                VM_FLAGS_FIXED);
            if (kr == KERN_SUCCESS && addr == static_cast<mach_vm_address_t>(cand)) {
                return static_cast<uintptr_t>(addr);
            }
        }
        if (step > 0) {
            const uintptr_t ustep = static_cast<uintptr_t>(step);
            if (cand > end_va || end_va - cand < ustep) break;
            cand += ustep;
        } else {
            const uintptr_t ustep = static_cast<uintptr_t>(-step);
            if (cand < end_va || cand - end_va < ustep) break;
            cand -= ustep;
        }
    }
    return 0;
}

static NearTrampolineSlab* acquire_near_slab_locked(uintptr_t target_addr, size_t need_bytes) noexcept {
    for (size_t i = 0; i < g_slab_count; ++i) {
        NearTrampolineSlab& s = g_slabs[i];
        if (s.used + need_bytes <= kApplePageSize && slab_within_near_range(s.rx_base, target_addr)) {
            return &s;
        }
    }

    if (g_slab_count >= kMaxSlabs) {
        return nullptr;
    }

    // Prefer `[anchor + 56 MiB .. anchor + 120 MiB]` so we land cleanly past Stellaris's
    // 50.6 MiB `__TEXT` + `__DATA_CONST` + `__DATA` + `__LINKEDIT` segments while staying
    // comfortably inside `+-128 MiB` `B imm26` range of every function in `__TEXT`.
    uintptr_t anchor = g_anchor_base;
    if (anchor == 0 || std::llabs(static_cast<int64_t>(anchor) - static_cast<int64_t>(target_addr)) > (64LL * 1024LL * 1024LL)) {
        anchor = target_addr & kPageMask;
    }

    constexpr uintptr_t k56MiB  = 56ULL * 1024ULL * 1024ULL;
    constexpr uintptr_t k120MiB = 120ULL * 1024ULL * 1024ULL;
    const intptr_t kStep = static_cast<intptr_t>(kApplePageSize);

    uintptr_t rx_va = try_alloc_fixed_slab_range(anchor + k56MiB, anchor + k120MiB, kStep, target_addr);
    if (rx_va == 0) {
        // Fallback 1: probe closer upward `[target + 64 KiB .. anchor + 56 MiB]` (e.g. small test binaries).
        rx_va = try_alloc_fixed_slab_range((target_addr & kPageMask) + (4ULL * kApplePageSize), anchor + k56MiB, kStep, target_addr);
    }
    if (rx_va == 0 && (target_addr & kPageMask) > kMinUserVaArm64 + kApplePageSize) {
        // Fallback 2: probe downward above 4 GiB `__PAGEZERO`.
        const uintptr_t hi = (target_addr & kPageMask) - kApplePageSize;
        const uintptr_t lo = (hi > kMinUserVaArm64 + k120MiB) ? (hi - k120MiB) : kMinUserVaArm64;
        rx_va = try_alloc_fixed_slab_range(hi, lo, -kStep, target_addr);
    }

    if (rx_va == 0) {
        return nullptr;
    }

    NearTrampolineSlab& s = g_slabs[g_slab_count];
    s.rx_base = rx_va;
    s.used    = 0;
    auto* words = reinterpret_cast<uint32_t*>(s.shadow);
    for (size_t i = 0; i < (kApplePageSize / sizeof(uint32_t)); ++i) {
        words[i] = kA64InsnBrk0;
    }

    if (publish_slab_shadow(s) != MacHookStatus::Ok) {
        mach_vm_deallocate(mach_task_self(), static_cast<mach_vm_address_t>(rx_va), kApplePageSize);
        s.rx_base = 0;
        return nullptr;
    }

    ++g_slab_count;
    return &s;
}

#endif // defined(__APPLE__)

static MacHookStatus check_overlap_locked(uintptr_t addr, size_t len) noexcept {
    for (size_t i = 0; i < g_detour_count; ++i) {
        const DetourEntry& d = g_detours[i];
        if (!d.active) continue;
        if (d.target_addr == addr) return MacHookStatus::AlreadyHooked;
        if (ranges_overlap(addr, len, d.target_addr, 4)) return MacHookStatus::RangeOverlap;
    }
    for (size_t i = 0; i < g_patch_count; ++i) {
        const PatchEntry& p = g_patches[i];
        if (!p.active) continue;
        if (p.target_addr == addr) return MacHookStatus::AlreadyHooked;
        if (ranges_overlap(addr, len, p.target_addr, p.byte_len)) return MacHookStatus::RangeOverlap;
    }
    return MacHookStatus::Ok;
}

} // namespace

bool mac_relocate_arm64_insn(
    uint32_t insn,
    uintptr_t orig_pc,
    uintptr_t tramp_pc,
    uint32_t* out_insns,
    size_t* out_word_count) noexcept
{
    if (!out_insns || !out_word_count || ((orig_pc | tramp_pc) & 3ULL) != 0) {
        return false;
    }

    size_t n = 0;

    // 1. Reject permanently undefined / exception generation (`SVC`, `HVC`, `SMC`, `BRK`, `HLT`, `UDF`).
    if ((insn & 0xFFFF0000u) == 0x00000000u ||
        (insn & 0xFF000000u) == 0xD4000000u) {
        return false;
    }

    // 2. Reject unconditional register branches (`RET`, `RETAA`, `RETAB`, `BR*`, `BLR*`, `ERET`, `DRPS`).
    if ((insn & 0xFE000000u) == 0xD6000000u) {
        return false;
    }

    // 3. Reject explicit PAC/AUT data-processing instructions (`PACIA`, `PACIB`, `AUTIA`, etc.).
    if ((insn & 0xFFFFC000u) == 0xDAC10000u) {
        return false;
    }

    // 4. Inspect HINT space (`0xD503201F` family):
    //    - Reject `PACIASP`/`PACIBSP`/`AUTIASP`/`AUTIBSP`/`PACIA1716` (`CRm == 1` or `CRm == 3`).
    //    - Pass through `BTI` (`CRm == 4`) cleanly as `BTI c` (`0xD503245F`) so indirect C++ calls
    //      via `orig_trampoline` function pointers satisfy BTI landing-pad rules.
    if ((insn & 0xFFFFF01Fu) == 0xD503201Fu) {
        const uint32_t crm = (insn >> 8) & 0xFu;
        if (crm == 1u || crm == 3u) {
            return false;
        }
        if (crm == 4u) {
            out_insns[n++] = kA64InsnBtiC;
            emit_jump(tramp_pc, orig_pc + 4ULL, 17u, out_insns, n);
            *out_word_count = n;
            return true;
        }
    }

    // 5. PC-relative `ADR` (`op=0`) / `ADRP` (`op=1`): `(insn & 0x1F000000) == 0x10000000`
    if ((insn & 0x1F000000u) == 0x10000000u) {
        const uint32_t rd   = insn & 0x1Fu;
        const uint32_t immlo = (insn >> 29) & 0x3u;
        const uint32_t immhi = (insn >> 5) & 0x7FFFFu;
        const uint32_t imm21 = (immhi << 2) | immlo;
        const int64_t  simm  = (static_cast<int64_t>(imm21) << 43) >> 43;

        uint64_t target_val = 0;
        if ((insn & 0x80000000u) == 0) {
            // ADR Xd, label
            target_val = static_cast<uint64_t>(static_cast<int64_t>(orig_pc) + simm);
        } else {
            // ADRP Xd, label
            target_val = static_cast<uint64_t>(static_cast<int64_t>(orig_pc & ~0xFFFULL) + (simm << 12));
        }

        if (rd == 31u) {
            out_insns[n++] = kA64InsnNop;
        } else {
            emit_mov64(rd, target_val, out_insns, n);
        }
        const uint32_t scratch = (rd == 16u) ? 17u : 16u;
        emit_jump(tramp_pc, orig_pc + 4ULL, scratch, out_insns, n);
        *out_word_count = n;
        return true;
    }

    // 6. Unconditional immediate `B label` (`0x14..0x17`) / `BL label` (`0x94..0x97`)
    if ((insn & 0x7C000000u) == 0x14000000u) {
        const uint32_t imm26  = insn & 0x03FFFFFFu;
        const int64_t  offset = (static_cast<int64_t>(imm26) << 38) >> 36;
        const uintptr_t target_pc = static_cast<uintptr_t>(static_cast<int64_t>(orig_pc) + offset);
        const bool is_bl = (insn & 0x80000000u) != 0;

        if (is_bl) {
            // Set X30 (LR) to exact `orig_pc + 4` and jump directly to `target_pc` so the callee
            // observes bit-identical LR and returns straight to `orig_pc + 4`.
            emit_mov64(30u, static_cast<uint64_t>(orig_pc + 4ULL), out_insns, n);
        }
        emit_jump(tramp_pc, target_pc, 16u, out_insns, n);
        *out_word_count = n;
        return true;
    }

    // 7. Conditional branch `B.cond label` / `BC.cond label` (`0x54000000`)
    if ((insn & 0xFF000000u) == 0x54000000u) {
        const uint32_t cond_and_hint = insn & 0x1Fu; // preserves bit 4 (BC.cond) and cond[3:0]
        const uint32_t imm19  = (insn >> 5) & 0x7FFFFu;
        const int64_t  offset = (static_cast<int64_t>(imm19) << 45) >> 43;
        const uintptr_t taken_pc = static_cast<uintptr_t>(static_cast<int64_t>(orig_pc) + offset);

        const size_t br_idx = n++;
        emit_jump(tramp_pc, orig_pc + 4ULL, 16u, out_insns, n);
        const uint32_t taken_word_off = static_cast<uint32_t>(n - br_idx);
        out_insns[br_idx] = 0x54000000u | (taken_word_off << 5) | cond_and_hint;
        emit_jump(tramp_pc, taken_pc, 16u, out_insns, n);
        *out_word_count = n;
        return true;
    }

    // 8. Compare and branch `CBZ` / `CBNZ` (`(insn & 0x7E000000) == 0x34000000`)
    if ((insn & 0x7E000000u) == 0x34000000u) {
        const uint32_t rt     = insn & 0x1Fu;
        const uint32_t imm19  = (insn >> 5) & 0x7FFFFu;
        const int64_t  offset = (static_cast<int64_t>(imm19) << 45) >> 43;
        const uintptr_t taken_pc = static_cast<uintptr_t>(static_cast<int64_t>(orig_pc) + offset);
        const uint32_t scratch = (rt == 16u) ? 17u : 16u;

        const size_t br_idx = n++;
        emit_jump(tramp_pc, orig_pc + 4ULL, scratch, out_insns, n);
        const uint32_t taken_word_off = static_cast<uint32_t>(n - br_idx);
        out_insns[br_idx] = (insn & 0xFF00001Fu) | (taken_word_off << 5);
        emit_jump(tramp_pc, taken_pc, scratch, out_insns, n);
        *out_word_count = n;
        return true;
    }

    // 9. Test bit and branch `TBZ` / `TBNZ` (`(insn & 0x7E000000) == 0x36000000`)
    if ((insn & 0x7E000000u) == 0x36000000u) {
        const uint32_t rt     = insn & 0x1Fu;
        const uint32_t imm14  = (insn >> 5) & 0x3FFFu;
        const int64_t  offset = (static_cast<int64_t>(imm14) << 50) >> 48;
        const uintptr_t taken_pc = static_cast<uintptr_t>(static_cast<int64_t>(orig_pc) + offset);
        const uint32_t scratch = (rt == 16u) ? 17u : 16u;

        const size_t br_idx = n++;
        emit_jump(tramp_pc, orig_pc + 4ULL, scratch, out_insns, n);
        const uint32_t taken_word_off = static_cast<uint32_t>(n - br_idx);
        out_insns[br_idx] = (insn & 0xFFF8001Fu) | ((taken_word_off & 0x3FFFu) << 5);
        emit_jump(tramp_pc, taken_pc, scratch, out_insns, n);
        *out_word_count = n;
        return true;
    }

    // 10. PC-relative literal loads `LDR Wt/Xt/LDRSW Xt/St/Dt/Qt, label` & `PRFM label`
    if ((insn & 0x3B000000u) == 0x18000000u) {
        const uint32_t opc    = (insn >> 30) & 0x3u;
        const uint32_t is_vec = (insn >> 26) & 0x1u;
        const uint32_t rt     = insn & 0x1Fu;
        const uint32_t imm19  = (insn >> 5) & 0x7FFFFu;
        const int64_t  offset = (static_cast<int64_t>(imm19) << 45) >> 43;
        const uint64_t lit_addr = static_cast<uint64_t>(static_cast<int64_t>(orig_pc) + offset);

        if (is_vec == 0u) {
            if (opc == 3u) {
                // PRFM literal hint: architectural no-op on state
                out_insns[n++] = kA64InsnNop;
            } else {
                const uint32_t addr_reg = (rt == 31u) ? 16u : rt;
                emit_mov64(addr_reg, lit_addr, out_insns, n);
                uint32_t ldr_op = 0;
                if (opc == 0u) {
                    ldr_op = 0xB9400000u; // LDR Wt, [Xaddr]
                } else if (opc == 1u) {
                    ldr_op = 0xF9400000u; // LDR Xt, [Xaddr]
                } else {
                    ldr_op = 0xB9800000u; // LDRSW Xt, [Xaddr]
                }
                out_insns[n++] = ldr_op | (addr_reg << 5) | rt;
            }
            const uint32_t scratch = (rt == 16u) ? 17u : 16u;
            emit_jump(tramp_pc, orig_pc + 4ULL, scratch, out_insns, n);
            *out_word_count = n;
            return true;
        } else {
            if (opc == 3u) {
                return false; // Unallocated (opc=11, V=1)
            }
            emit_mov64(16u, lit_addr, out_insns, n);
            uint32_t ldr_vec_op = 0;
            if (opc == 0u) {
                ldr_vec_op = 0xBD400000u; // LDR St, [X16]
            } else if (opc == 1u) {
                ldr_vec_op = 0xFD400000u; // LDR Dt, [X16]
            } else {
                ldr_vec_op = 0x3DC00000u; // LDR Qt, [X16]
            }
            out_insns[n++] = ldr_vec_op | (16u << 5) | rt;
            emit_jump(tramp_pc, orig_pc + 4ULL, 17u, out_insns, n);
            *out_word_count = n;
            return true;
        }
    }

    // 11. Position-independent A64 instruction (e.g., `STP`, `SUB SP, SP, #imm`, `MOV`, etc.):
    //     Copy verbatim and jump back to `orig_pc + 4`.
    out_insns[n++] = insn;
    // Choose X17 for far fallback just in case `insn` modified X16.
    emit_jump(tramp_pc, orig_pc + 4ULL, 17u, out_insns, n);
    *out_word_count = n;
    return true;
}

bool mac_hook_init(uintptr_t exe_base, MacLogFn log_fn) noexcept {
#if defined(__APPLE__)
    pthread_mutex_lock(&g_hook_mutex);
    if (exe_base != 0) {
        g_anchor_base = exe_base & kPageMask;
    }
    if (log_fn) {
        g_log_fn = log_fn;
    }
    pthread_mutex_unlock(&g_hook_mutex);
    return true;
#else
    (void)exe_base;
    (void)log_fn;
    return false;
#endif
}

void mac_hook_set_logger(MacLogFn log_fn) noexcept {
#if defined(__APPLE__)
    pthread_mutex_lock(&g_hook_mutex);
    g_log_fn = log_fn;
    pthread_mutex_unlock(&g_hook_mutex);
#else
    (void)log_fn;
#endif
}

MacHookStatus mac_install_detour_ex(
    const char* name,
    uintptr_t target_addr,
    const uint8_t expected_sig[12],
    void* detour_fn,
    void** out_orig_trampoline) noexcept
{
#if defined(__APPLE__)
    if (out_orig_trampoline) {
        *out_orig_trampoline = nullptr;
    }
    if (target_addr == 0 || !detour_fn) {
        return MacHookStatus::InvalidArg;
    }
    if ((target_addr & 3ULL) != 0) {
        return MacHookStatus::UnalignedAddress;
    }

    pthread_mutex_lock(&g_hook_mutex);

    const MacHookStatus ov = check_overlap_locked(target_addr, 4);
    if (ov != MacHookStatus::Ok) {
        hook_logf("HOOK   FAIL %-32s target=0x%llx reason=%s",
                  name ? name : "unnamed",
                  static_cast<unsigned long long>(target_addr),
                  mac_hook_status_str(ov));
        pthread_mutex_unlock(&g_hook_mutex);
        return ov;
    }

    const size_t check_len = expected_sig ? 12u : 4u;
    if (!is_range_readable(target_addr, check_len)) {
        hook_logf("HOOK   FAIL %-32s target=0x%llx reason=unmapped_target",
                  name ? name : "unnamed",
                  static_cast<unsigned long long>(target_addr));
        pthread_mutex_unlock(&g_hook_mutex);
        return MacHookStatus::UnmappedTarget;
    }

    if (expected_sig && std::memcmp(reinterpret_cast<const void*>(target_addr), expected_sig, 12) != 0) {
        const auto* cur = reinterpret_cast<const uint8_t*>(target_addr);
        hook_logf("HOOK   FAIL %-32s target=0x%llx reason=signature_mismatch got=%02X%02X%02X%02X_%02X%02X%02X%02X_%02X%02X%02X%02X",
                  name ? name : "unnamed",
                  static_cast<unsigned long long>(target_addr),
                  cur[0], cur[1], cur[2], cur[3],
                  cur[4], cur[5], cur[6], cur[7],
                  cur[8], cur[9], cur[10], cur[11]);
        pthread_mutex_unlock(&g_hook_mutex);
        return MacHookStatus::SignatureMismatch;
    }

    if (g_detour_count >= kMaxDetours) {
        pthread_mutex_unlock(&g_hook_mutex);
        return MacHookStatus::NearSlabExhausted;
    }

    uint32_t orig_insn = 0;
    std::memcpy(&orig_insn, reinterpret_cast<const void*>(target_addr), sizeof(orig_insn));

    NearTrampolineSlab* slab = acquire_near_slab_locked(target_addr, kHookSlotBytes);
    if (!slab) {
        hook_logf("HOOK   FAIL %-32s target=0x%llx reason=near_slab_exhausted",
                  name ? name : "unnamed",
                  static_cast<unsigned long long>(target_addr));
        pthread_mutex_unlock(&g_hook_mutex);
        return MacHookStatus::NearSlabExhausted;
    }

    const size_t    slot_off   = slab->used;
    const uintptr_t stub_addr  = slab->rx_base + slot_off;
    const uintptr_t tramp_addr = stub_addr + 16ULL;

    uint32_t entry_branch = 0;
    if (!encode_b_imm26(target_addr, stub_addr, &entry_branch)) {
        pthread_mutex_unlock(&g_hook_mutex);
        return MacHookStatus::BranchOutOfRange;
    }

    uint32_t tramp_words[16] = {};
    size_t tramp_word_count = 0;
    if (!mac_relocate_arm64_insn(orig_insn, target_addr, tramp_addr, tramp_words, &tramp_word_count) ||
        tramp_word_count == 0 ||
        (tramp_word_count * sizeof(uint32_t)) > (kHookSlotBytes - 16u)) {
        hook_logf("HOOK   FAIL %-32s target=0x%llx insn=0x%08X reason=unsupported_stolen_insn",
                  name ? name : "unnamed",
                  static_cast<unsigned long long>(target_addr),
                  orig_insn);
        pthread_mutex_unlock(&g_hook_mutex);
        return MacHookStatus::UnsupportedStolenInsn;
    }

    // Write 16-byte entry stub (`LDR X16, #8; BR X16; .quad detour_fn`) + relocated trampoline into shadow buffer.
    uint8_t* slot_shadow = slab->shadow + slot_off;
    const uint32_t stub_hdr[2] = {
        0x58000050u, // LDR X16, #8
        0xD61F0200u  // BR  X16
    };
    const uint64_t detour_va = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(detour_fn));
    std::memcpy(slot_shadow + 0, stub_hdr, sizeof(stub_hdr));
    std::memcpy(slot_shadow + 8, &detour_va, sizeof(detour_va));
    std::memcpy(slot_shadow + 16, tramp_words, tramp_word_count * sizeof(uint32_t));

    MacHookStatus st = publish_slab_shadow(*slab);
    if (st != MacHookStatus::Ok) {
        // Roll back shadow slot back to BRK #0
        auto* words = reinterpret_cast<uint32_t*>(slot_shadow);
        for (size_t i = 0; i < (kHookSlotBytes / sizeof(uint32_t)); ++i) {
            words[i] = kA64InsnBrk0;
        }
        pthread_mutex_unlock(&g_hook_mutex);
        return st;
    }

    // Store `*out_orig_trampoline` BEFORE patching `target_addr` so any concurrent thread
    // entering `detour_fn` the instant `mach_vm_remap` completes observes a valid trampoline pointer!
    if (out_orig_trampoline) {
        *out_orig_trampoline = reinterpret_cast<void*>(tramp_addr);
    }

    st = remap_write_range(target_addr, reinterpret_cast<const uint8_t*>(&entry_branch), sizeof(entry_branch));
    if (st != MacHookStatus::Ok) {
        if (out_orig_trampoline) {
            *out_orig_trampoline = nullptr;
        }
        hook_logf("HOOK   FAIL %-32s target=0x%llx reason=%s",
                  name ? name : "unnamed",
                  static_cast<unsigned long long>(target_addr),
                  mac_hook_status_str(st));
        pthread_mutex_unlock(&g_hook_mutex);
        return st;
    }

    slab->used += kHookSlotBytes;

    DetourEntry& entry = g_detours[g_detour_count++];
    copy_label(entry.name, name);
    entry.target_addr = target_addr;
    entry.stub_addr   = stub_addr;
    entry.tramp_addr  = tramp_addr;
    entry.orig_insn   = orig_insn;
    entry.install_seq = ++g_install_seq_counter;
    entry.active      = true;

    hook_logf("HOOK   OK   %-32s target=0x%llx -> stub=0x%llx tramp=0x%llx orig=0x%08X",
              entry.name,
              static_cast<unsigned long long>(target_addr),
              static_cast<unsigned long long>(stub_addr),
              static_cast<unsigned long long>(tramp_addr),
              orig_insn);

    pthread_mutex_unlock(&g_hook_mutex);
    return MacHookStatus::Ok;
#else
    (void)name;
    (void)target_addr;
    (void)expected_sig;
    (void)detour_fn;
    (void)out_orig_trampoline;
    return MacHookStatus::VmRemapFailed;
#endif
}

bool mac_install_detour(
    const char* name,
    uintptr_t target_addr,
    const uint8_t expected_sig[12],
    void* detour_fn,
    void** out_orig_trampoline)
{
    return mac_install_detour_ex(name, target_addr, expected_sig, detour_fn, out_orig_trampoline) == MacHookStatus::Ok;
}

MacHookStatus mac_apply_patch_ex(
    const char* name,
    uintptr_t target_addr,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t byte_len) noexcept
{
#if defined(__APPLE__)
    if (target_addr == 0 || !patch_bytes || byte_len == 0) {
        return MacHookStatus::InvalidArg;
    }

    pthread_mutex_lock(&g_hook_mutex);

    const MacHookStatus ov = check_overlap_locked(target_addr, byte_len);
    if (ov != MacHookStatus::Ok) {
        hook_logf("PATCH  FAIL %-32s target=0x%llx len=%zuB reason=%s",
                  name ? name : "unnamed",
                  static_cast<unsigned long long>(target_addr),
                  byte_len,
                  mac_hook_status_str(ov));
        pthread_mutex_unlock(&g_hook_mutex);
        return ov;
    }

    if (!is_range_readable(target_addr, byte_len)) {
        pthread_mutex_unlock(&g_hook_mutex);
        return MacHookStatus::UnmappedTarget;
    }

    if (expected_bytes && std::memcmp(reinterpret_cast<const void*>(target_addr), expected_bytes, byte_len) != 0) {
        hook_logf("PATCH  FAIL %-32s target=0x%llx len=%zuB reason=signature_mismatch",
                  name ? name : "unnamed",
                  static_cast<unsigned long long>(target_addr),
                  byte_len);
        pthread_mutex_unlock(&g_hook_mutex);
        return MacHookStatus::SignatureMismatch;
    }

    if (g_patch_count >= kMaxPatches) {
        pthread_mutex_unlock(&g_hook_mutex);
        return MacHookStatus::NearSlabExhausted;
    }

    uint8_t* heap_orig = nullptr;
    if (byte_len > kInlinePatchCap) {
        heap_orig = static_cast<uint8_t*>(std::malloc(byte_len));
        if (!heap_orig) {
            pthread_mutex_unlock(&g_hook_mutex);
            return MacHookStatus::VmAllocateFailed;
        }
        std::memcpy(heap_orig, reinterpret_cast<const void*>(target_addr), byte_len);
    }

    uint8_t inline_saved[kInlinePatchCap] = {};
    if (!heap_orig) {
        std::memcpy(inline_saved, reinterpret_cast<const void*>(target_addr), byte_len);
    }

    const MacHookStatus st = remap_write_range(target_addr, patch_bytes, byte_len);
    if (st != MacHookStatus::Ok) {
        if (heap_orig) {
            std::free(heap_orig);
        }
        hook_logf("PATCH  FAIL %-32s target=0x%llx len=%zuB reason=%s",
                  name ? name : "unnamed",
                  static_cast<unsigned long long>(target_addr),
                  byte_len,
                  mac_hook_status_str(st));
        pthread_mutex_unlock(&g_hook_mutex);
        return st;
    }

    PatchEntry& entry = g_patches[g_patch_count++];
    copy_label(entry.name, name);
    entry.target_addr = target_addr;
    entry.byte_len    = byte_len;
    entry.heap_orig   = heap_orig;
    if (!heap_orig) {
        std::memcpy(entry.inline_orig, inline_saved, byte_len);
    }
    entry.install_seq = ++g_install_seq_counter;
    entry.active      = true;

    hook_logf("PATCH  OK   %-32s target=0x%llx len=%zuB",
              entry.name,
              static_cast<unsigned long long>(target_addr),
              byte_len);

    pthread_mutex_unlock(&g_hook_mutex);
    return MacHookStatus::Ok;
#else
    (void)name;
    (void)target_addr;
    (void)expected_bytes;
    (void)patch_bytes;
    (void)byte_len;
    return MacHookStatus::VmRemapFailed;
#endif
}

bool mac_apply_patch(
    const char* name,
    uintptr_t target_addr,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t byte_len)
{
    return mac_apply_patch_ex(name, target_addr, expected_bytes, patch_bytes, byte_len) == MacHookStatus::Ok;
}

void* mac_alloc_near_code(uintptr_t near_addr, const void* code_bytes, size_t byte_len) noexcept {
#if defined(__APPLE__)
    if (near_addr == 0 || !code_bytes || byte_len == 0) {
        return nullptr;
    }
    const size_t aligned_len = (byte_len + 15u) & ~size_t(15u);
    if (aligned_len > kApplePageSize) {
        return nullptr;
    }

    pthread_mutex_lock(&g_hook_mutex);
    NearTrampolineSlab* slab = acquire_near_slab_locked(near_addr, aligned_len);
    if (!slab) {
        pthread_mutex_unlock(&g_hook_mutex);
        return nullptr;
    }

    const size_t off = slab->used;
    std::memcpy(slab->shadow + off, code_bytes, byte_len);
    if (publish_slab_shadow(*slab) != MacHookStatus::Ok) {
        auto* words = reinterpret_cast<uint32_t*>(slab->shadow + off);
        for (size_t i = 0; i < (aligned_len / sizeof(uint32_t)); ++i) {
            words[i] = kA64InsnBrk0;
        }
        pthread_mutex_unlock(&g_hook_mutex);
        return nullptr;
    }

    slab->used += aligned_len;
    void* rx_ptr = reinterpret_cast<void*>(slab->rx_base + off);
    pthread_mutex_unlock(&g_hook_mutex);
    return rx_ptr;
#else
    (void)near_addr;
    (void)code_bytes;
    (void)byte_len;
    return nullptr;
#endif
}

bool mac_is_range_hooked(uintptr_t addr, size_t byte_len) noexcept {
#if defined(__APPLE__)
    pthread_mutex_lock(&g_hook_mutex);
    const bool hooked = (check_overlap_locked(addr, byte_len) != MacHookStatus::Ok);
    pthread_mutex_unlock(&g_hook_mutex);
    return hooked;
#else
    (void)addr;
    (void)byte_len;
    return false;
#endif
}

MacHookStats mac_hook_get_stats() noexcept {
    MacHookStats stats{};
#if defined(__APPLE__)
    pthread_mutex_lock(&g_hook_mutex);
    for (size_t i = 0; i < g_detour_count; ++i) {
        if (g_detours[i].active) ++stats.detours_active;
    }
    for (size_t i = 0; i < g_patch_count; ++i) {
        if (g_patches[i].active) ++stats.patches_active;
    }
    stats.slabs_allocated = static_cast<uint32_t>(g_slab_count);
    stats.pages_remapped  = g_pages_remapped;
    pthread_mutex_unlock(&g_hook_mutex);
#endif
    return stats;
}

bool mac_uninstall_hook(uintptr_t target_addr) noexcept {
#if defined(__APPLE__)
    pthread_mutex_lock(&g_hook_mutex);
    for (size_t i = g_detour_count; i > 0; --i) {
        DetourEntry& d = g_detours[i - 1];
        if (d.active && d.target_addr == target_addr) {
            const bool ok = (remap_write_range(d.target_addr, reinterpret_cast<const uint8_t*>(&d.orig_insn), 4) == MacHookStatus::Ok);
            if (ok) {
                d.active = false;
                while (g_detour_count > 0 && !g_detours[g_detour_count - 1].active) {
                    g_detours[g_detour_count - 1] = DetourEntry{};
                    --g_detour_count;
                }
            }
            pthread_mutex_unlock(&g_hook_mutex);
            return ok;
        }
    }
    for (size_t i = g_patch_count; i > 0; --i) {
        PatchEntry& p = g_patches[i - 1];
        if (p.active && p.target_addr == target_addr) {
            const bool ok = (remap_write_range(p.target_addr, p.orig_data(), p.byte_len) == MacHookStatus::Ok);
            if (ok) {
                p.active = false;
                if (p.heap_orig) {
                    std::free(p.heap_orig);
                    p.heap_orig = nullptr;
                }
                while (g_patch_count > 0 && !g_patches[g_patch_count - 1].active) {
                    g_patches[g_patch_count - 1] = PatchEntry{};
                    --g_patch_count;
                }
            }
            pthread_mutex_unlock(&g_hook_mutex);
            return ok;
        }
    }
    pthread_mutex_unlock(&g_hook_mutex);
    return false;
#else
    (void)target_addr;
    return false;
#endif
}

MacHookTxMark mac_hook_tx_begin() noexcept {
    MacHookTxMark mark{};
#if defined(__APPLE__)
    pthread_mutex_lock(&g_hook_mutex);
    mark.detour_mark = static_cast<uint32_t>(g_detour_count);
    mark.patch_mark  = static_cast<uint32_t>(g_patch_count);
    pthread_mutex_unlock(&g_hook_mutex);
#endif
    return mark;
}

void mac_hook_tx_rollback(MacHookTxMark mark) noexcept {
#if defined(__APPLE__)
    pthread_mutex_lock(&g_hook_mutex);

    const size_t d_mark = std::min<size_t>(mark.detour_mark, g_detour_count);
    const size_t p_mark = std::min<size_t>(mark.patch_mark, g_patch_count);

    // Uninstall active patches and detours installed after `mark` in strict reverse `install_seq` order.
    for (;;) {
        uint32_t best_seq = 0;
        bool     is_patch = false;
        size_t   best_idx = 0;

        for (size_t i = d_mark; i < g_detour_count; ++i) {
            if (g_detours[i].active && g_detours[i].install_seq > best_seq) {
                best_seq = g_detours[i].install_seq;
                is_patch = false;
                best_idx = i;
            }
        }
        for (size_t i = p_mark; i < g_patch_count; ++i) {
            if (g_patches[i].active && g_patches[i].install_seq > best_seq) {
                best_seq = g_patches[i].install_seq;
                is_patch = true;
                best_idx = i;
            }
        }

        if (best_seq == 0) {
            break;
        }

        if (is_patch) {
            PatchEntry& p = g_patches[best_idx];
            remap_write_range(p.target_addr, p.orig_data(), p.byte_len);
            if (p.heap_orig) {
                std::free(p.heap_orig);
                p.heap_orig = nullptr;
            }
            p.active = false;
        } else {
            DetourEntry& d = g_detours[best_idx];
            remap_write_range(d.target_addr, reinterpret_cast<const uint8_t*>(&d.orig_insn), 4);
            d.active = false;
        }
    }

    for (size_t i = d_mark; i < g_detour_count; ++i) {
        g_detours[i] = DetourEntry{};
    }
    for (size_t i = p_mark; i < g_patch_count; ++i) {
        if (g_patches[i].heap_orig) {
            std::free(g_patches[i].heap_orig);
            g_patches[i].heap_orig = nullptr;
        }
        g_patches[i] = PatchEntry{};
    }

    g_detour_count = d_mark;
    g_patch_count  = p_mark;

    pthread_mutex_unlock(&g_hook_mutex);
#else
    (void)mark;
#endif
}

void mac_uninstall_all_hooks() noexcept {
    mac_hook_tx_rollback(MacHookTxMark{0u, 0u});
}

bool mac_extract_macho_uuid(const void* mach_header_64_ptr, uint8_t out_uuid[16]) noexcept {
#if defined(__APPLE__)
    if (!mach_header_64_ptr || !out_uuid) {
        return false;
    }
    const auto* hdr = static_cast<const struct mach_header_64*>(mach_header_64_ptr);
    if (hdr->magic != MH_MAGIC_64) {
        return false;
    }
    if (hdr->ncmds == 0 || hdr->sizeofcmds == 0 || hdr->sizeofcmds > (16u * 1024u * 1024u)) {
        return false;
    }

    const uint8_t* cmd_ptr = reinterpret_cast<const uint8_t*>(hdr) + sizeof(struct mach_header_64);
    const uint8_t* cmd_end = cmd_ptr + hdr->sizeofcmds;

    for (uint32_t i = 0; i < hdr->ncmds; ++i) {
        if (cmd_ptr + sizeof(struct load_command) > cmd_end) {
            return false;
        }
        const auto* lc = reinterpret_cast<const struct load_command*>(cmd_ptr);
        if (lc->cmdsize < sizeof(struct load_command) ||
            (lc->cmdsize & 3u) != 0 ||
            cmd_ptr + lc->cmdsize > cmd_end) {
            return false;
        }
        if (lc->cmd == LC_UUID) {
            if (lc->cmdsize < sizeof(struct uuid_command)) {
                return false;
            }
            const auto* uc = reinterpret_cast<const struct uuid_command*>(cmd_ptr);
            std::memcpy(out_uuid, uc->uuid, 16);
            return true;
        }
        cmd_ptr += lc->cmdsize;
    }
    return false;
#else
    (void)mach_header_64_ptr;
    (void)out_uuid;
    return false;
#endif
}

bool mac_find_main_executable(
    uintptr_t* out_exe_base,
    uint8_t out_uuid[16],
    const char** out_image_path) noexcept
{
#if defined(__APPLE__)
    if (out_exe_base) *out_exe_base = 0;
    if (out_image_path) *out_image_path = nullptr;
    if (!out_uuid) return false;
    std::memset(out_uuid, 0, 16);

    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const struct mach_header* raw_hdr = _dyld_get_image_header(i);
        if (!raw_hdr || raw_hdr->magic != MH_MAGIC_64) {
            continue;
        }
        const auto* hdr64 = reinterpret_cast<const struct mach_header_64*>(raw_hdr);
        if (hdr64->filetype != MH_EXECUTE) {
            continue;
        }
        if (out_exe_base) {
            *out_exe_base = reinterpret_cast<uintptr_t>(hdr64);
        }
        if (out_image_path) {
            *out_image_path = _dyld_get_image_name(i);
        }
        return mac_extract_macho_uuid(hdr64, out_uuid);
    }
    return false;
#else
    (void)out_exe_base;
    (void)out_uuid;
    (void)out_image_path;
    return false;
#endif
}

} // namespace mts::mac
