#include "hook.h"
#include "mt_module.h"
#include "pal/pal_mem.h"
#include "pal/pal_sync.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mutex>
#include <pthread.h>
#include <sys/mman.h>

namespace mts {

namespace {

constexpr size_t kSlabSize       = 256u * 1024u; // 16 KiB-aligned near MAP_JIT slab
constexpr size_t kMaxDetours     = 128u;
constexpr size_t kMaxCodePatches = 64u;
constexpr size_t kMaxPatchBytes  = 32u;

struct ManagedDetour {
    char       name[64] = {};
    HookRecord record{};
};

struct ManagedCodePatch {
    char      name[64]                    = {};
    uintptr_t target_addr                 = 0;
    size_t    len                         = 0;
    uint8_t   orig_bytes[kMaxPatchBytes]  = {};
    bool      installed                   = false;
};

MtsLock          g_hook_lock{};
MtLogFn          g_hook_logger = nullptr;
uintptr_t        g_near_base   = 0;
uint8_t*         g_jit_slab    = nullptr;
size_t           g_jit_size    = 0;
size_t           g_jit_cursor  = 0;
ManagedDetour    g_detours[kMaxDetours]{};
size_t           g_detour_count = 0;
ManagedCodePatch g_patches[kMaxCodePatches]{};
size_t           g_patch_count  = 0;

template <typename... Args>
void hook_logf(const char* fmt, Args... args) {
    MtLogFn fn = g_hook_logger;
    if (fn) {
        fn(fmt, args...);
    }
}

inline int64_t sign_extend(uint64_t val, int bits) noexcept {
    const uint64_t shift = 64u - static_cast<uint64_t>(bits);
    return static_cast<int64_t>(val << shift) >> shift;
}

inline bool is_in_b26_range(uintptr_t from, uintptr_t to) noexcept {
    const int64_t diff = static_cast<int64_t>(to) - static_cast<int64_t>(from);
    if ((diff & 3LL) != 0LL) return false;
    return diff >= -134217728LL && diff <= 134217724LL; // [-128 MiB, +128 MiB - 4]
}

inline uint32_t encode_b26(uintptr_t from, uintptr_t to) noexcept {
    const int64_t diff = (static_cast<int64_t>(to) - static_cast<int64_t>(from)) >> 2;
    return 0x14000000u | (static_cast<uint32_t>(diff) & 0x03FFFFFFu);
}

bool ensure_jit_slab_locked(uintptr_t near_hint) noexcept {
    if (g_jit_slab) return true;

    const size_t page_sz = mts_page_size();
    const size_t alloc_sz = (kSlabSize + page_sz - 1u) & ~(page_sz - 1u);
    const uintptr_t base = near_hint ? near_hint : g_near_base;

    void* slab = MAP_FAILED;
    if (base != 0) {
        const uintptr_t aligned_base = base & ~(page_sz - 1u);
        // Prefer offsets [+64 MiB .. +120 MiB] and [-1 MiB .. -120 MiB] around exe_base
        // so both __TEXT (~50 MiB) and nearby MAP_JIT share +/-128 MiB B.rel26 reach.
        for (int pass = 0; pass < 2 && slab == MAP_FAILED; ++pass) {
            const uintptr_t start_off = (pass == 0) ? 0x03400000ULL : 0x00100000ULL;
            const uintptr_t end_off   = 0x07C00000ULL;
            for (uintptr_t off = start_off; off <= end_off; off += 0x00100000ULL) {
                const uintptr_t hint = (pass == 0)
                    ? (aligned_base + off)
                    : ((aligned_base > off) ? (aligned_base - off) : 0u);
                if (hint < page_sz) continue;
                void* cand = ::mmap(
                    reinterpret_cast<void*>(hint),
                    alloc_sz,
                    PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT,
                    -1,
                    0);
                if (cand != MAP_FAILED) {
                    if (is_in_b26_range(base, reinterpret_cast<uintptr_t>(cand))) {
                        slab = cand;
                        break;
                    }
                    ::munmap(cand, alloc_sz);
                }
            }
        }
    }

    if (slab == MAP_FAILED) {
        slab = ::mmap(
            nullptr,
            alloc_sz,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT,
            -1,
            0);
    }

    if (slab == MAP_FAILED) {
        return false;
    }

    g_jit_slab   = static_cast<uint8_t*>(slab);
    g_jit_size   = alloc_sz;
    g_jit_cursor = 0u;
    return true;
}

void* alloc_jit_bytes_locked(uintptr_t near_hint, size_t size, size_t align = 16u) noexcept {
    if (!ensure_jit_slab_locked(near_hint)) {
        return nullptr;
    }
    const size_t mask = align - 1u;
    const size_t aligned = (g_jit_cursor + mask) & ~mask;
    if (aligned + size <= g_jit_size) {
        void* ptr = g_jit_slab + aligned;
        g_jit_cursor = aligned + size;
        return ptr;
    }

    // Overflow fallback: allocate an independent 16 KiB MAP_JIT chunk.
    const size_t page_sz = mts_page_size();
    const size_t sz = (size + page_sz - 1u) & ~(page_sz - 1u);
    void* extra = ::mmap(
        nullptr,
        sz,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT,
        -1,
        0);
    return (extra != MAP_FAILED) ? extra : nullptr;
}

struct JitWriteGuard {
    JitWriteGuard() noexcept  { ::pthread_jit_write_protect_np(0); }
    ~JitWriteGuard() noexcept { ::pthread_jit_write_protect_np(1); }
};

void emit_u32(uint8_t*& dst, uint32_t insn) noexcept {
    std::memcpy(dst, &insn, sizeof(insn));
    dst += sizeof(insn);
}

void emit_u64(uint8_t*& dst, uint64_t val) noexcept {
    std::memcpy(dst, &val, sizeof(val));
    dst += sizeof(val);
}

void emit_abs_jump_x16(uint8_t*& dst, uintptr_t addr) noexcept {
    emit_u32(dst, 0x58000050u); // LDR X16, #8
    emit_u32(dst, 0xD61F0200u); // BR X16
    emit_u64(dst, static_cast<uint64_t>(addr));
}

bool is_arm64_ret(uint32_t insn) noexcept {
    if ((insn & 0xFFFFFC1Fu) == 0xD65F0000u) return true; // RET [Xn]
    if (insn == 0xD65F0BFFu || insn == 0xD65F0FFFu) return true; // RETAA / RETAB
    if ((insn & 0xFFFFFC00u) == 0xD69F0000u) return true; // ERET
    return false;
}

HookStatus relocate_one_insn(
    uint32_t  insn,
    uintptr_t pc,
    uint8_t*& out,
    uint8_t*  out_end,
    uintptr_t reject_start,
    uintptr_t reject_end) noexcept
{
    auto need = [&](size_t bytes) -> bool {
        return static_cast<size_t>(out_end - out) >= bytes;
    };
    auto is_internal_branch = [&](uintptr_t dst) -> bool {
        return reject_start < reject_end && dst >= reject_start && dst < reject_end;
    };

    // 1. B imm26 / BL imm26
    if ((insn & 0xFC000000u) == 0x14000000u || (insn & 0xFC000000u) == 0x94000000u) {
        const bool is_link = (insn & 0x80000000u) != 0u;
        const int64_t off  = sign_extend(insn & 0x03FFFFFFu, 26) * 4;
        const uintptr_t dst = static_cast<uintptr_t>(static_cast<int64_t>(pc) + off);
        if (is_internal_branch(dst)) return HookStatus::ShortBranchInPrologue;
        if (is_link) {
            if (!need(20u)) return HookStatus::PoolExhausted;
            emit_u32(out, 0x58000070u); // LDR X16, #12
            emit_u32(out, 0xD63F0200u); // BLR X16
            emit_u32(out, 0x14000003u); // B #12 (over .quad)
            emit_u64(out, static_cast<uint64_t>(dst));
        } else {
            if (!need(16u)) return HookStatus::PoolExhausted;
            emit_abs_jump_x16(out, dst);
        }
        return HookStatus::Ok;
    }

    // 2. B.cond imm19
    if ((insn & 0xFF000010u) == 0x54000000u) {
        const int64_t off  = sign_extend((insn >> 5) & 0x7FFFFu, 19) * 4;
        const uintptr_t dst = static_cast<uintptr_t>(static_cast<int64_t>(pc) + off);
        if (is_internal_branch(dst)) return HookStatus::ShortBranchInPrologue;
        const uint32_t cond = insn & 0xFu;
        if (cond >= 14u) {
            if (!need(16u)) return HookStatus::PoolExhausted;
            emit_abs_jump_x16(out, dst);
        } else {
            if (!need(20u)) return HookStatus::PoolExhausted;
            const uint32_t inv_cond = cond ^ 1u;
            emit_u32(out, 0x54000000u | (5u << 5) | inv_cond); // B.!cond +20
            emit_abs_jump_x16(out, dst);
        }
        return HookStatus::Ok;
    }

    // 3. CBZ / CBNZ imm19
    if ((insn & 0x7E000000u) == 0x34000000u) {
        const int64_t off  = sign_extend((insn >> 5) & 0x7FFFFu, 19) * 4;
        const uintptr_t dst = static_cast<uintptr_t>(static_cast<int64_t>(pc) + off);
        if (is_internal_branch(dst)) return HookStatus::ShortBranchInPrologue;
        if (!need(20u)) return HookStatus::PoolExhausted;
        const uint32_t inv = ((insn & ~(0x7FFFFu << 5)) ^ (1u << 24)) | (5u << 5);
        emit_u32(out, inv);
        emit_abs_jump_x16(out, dst);
        return HookStatus::Ok;
    }

    // 4. TBZ / TBNZ imm14
    if ((insn & 0x7E000000u) == 0x36000000u) {
        const int64_t off  = sign_extend((insn >> 5) & 0x3FFFu, 14) * 4;
        const uintptr_t dst = static_cast<uintptr_t>(static_cast<int64_t>(pc) + off);
        if (is_internal_branch(dst)) return HookStatus::ShortBranchInPrologue;
        if (!need(20u)) return HookStatus::PoolExhausted;
        const uint32_t inv = ((insn & ~(0x3FFFu << 5)) ^ (1u << 24)) | (5u << 5);
        emit_u32(out, inv);
        emit_abs_jump_x16(out, dst);
        return HookStatus::Ok;
    }

    // 5. ADR / ADRP
    if ((insn & 0x1F000000u) == 0x10000000u) {
        const bool is_adrp  = (insn & 0x80000000u) != 0u;
        const uint64_t lo   = (insn >> 29) & 0x3u;
        const uint64_t hi   = (insn >> 5) & 0x7FFFFu;
        const int64_t imm21 = sign_extend((hi << 2) | lo, 21);
        const uint64_t base = is_adrp ? (static_cast<uint64_t>(pc) & ~0xFFFULL) : static_cast<uint64_t>(pc);
        const int64_t  disp = is_adrp ? (imm21 << 12) : imm21;
        const uint64_t abs  = static_cast<uint64_t>(static_cast<int64_t>(base) + disp);
        const uint32_t rd   = insn & 0x1Fu;
        if (rd == 31u) {
            if (!need(4u)) return HookStatus::PoolExhausted;
            emit_u32(out, 0xD503201Fu); // NOP
        } else {
            if (!need(16u)) return HookStatus::PoolExhausted;
            emit_u32(out, 0x58000040u | rd); // LDR Xd, #8
            emit_u32(out, 0x14000003u);      // B #12 (over .quad)
            emit_u64(out, abs);
        }
        return HookStatus::Ok;
    }

    // 6a. LDR (literal) GPR & PRFM (literal) (V == 0, bits [29:24] == 011000)
    if ((insn & 0x3F000000u) == 0x18000000u) {
        const uint32_t opc = (insn >> 30) & 3u;
        const uint32_t rt  = insn & 0x1Fu;
        const int64_t  off = sign_extend((insn >> 5) & 0x7FFFFu, 19) * 4;
        const uint64_t lit_addr = static_cast<uint64_t>(static_cast<int64_t>(pc) + off);
        if (opc == 3u || rt == 31u) {
            if (!need(4u)) return HookStatus::PoolExhausted;
            emit_u32(out, 0xD503201Fu); // NOP (PRFM or WZR/XZR)
            return HookStatus::Ok;
        }
        if (!need(20u)) return HookStatus::PoolExhausted;
        emit_u32(out, 0x58000060u | rt); // LDR Xt, #12
        uint32_t load_reg = 0;
        if (opc == 0u)      load_reg = 0xB9400000u | (rt << 5) | rt; // LDR Wt, [Xt]
        else if (opc == 1u) load_reg = 0xF9400000u | (rt << 5) | rt; // LDR Xt, [Xt]
        else                load_reg = 0xB9800000u | (rt << 5) | rt; // LDRSW Xt, [Xt]
        emit_u32(out, load_reg);
        emit_u32(out, 0x14000003u); // B #12 (over .quad)
        emit_u64(out, lit_addr);
        return HookStatus::Ok;
    }

    // 6b. LDR (literal) FP/SIMD (S/D/Q)
    if ((insn & 0x3F000000u) == 0x1C000000u) {
        const uint32_t opc = (insn >> 30) & 3u;
        if (opc == 3u) return HookStatus::DecodeFailed;
        const uint32_t rt  = insn & 0x1Fu;
        const int64_t  off = sign_extend((insn >> 5) & 0x7FFFFu, 19) * 4;
        const uint64_t lit_addr = static_cast<uint64_t>(static_cast<int64_t>(pc) + off);
        if (!need(20u)) return HookStatus::PoolExhausted;
        emit_u32(out, 0x58000070u); // LDR X16, #12
        uint32_t load_v = 0;
        if (opc == 0u)      load_v = 0xBD400000u | (16u << 5) | rt; // LDR St, [X16]
        else if (opc == 1u) load_v = 0xFD400000u | (16u << 5) | rt; // LDR Dt, [X16]
        else                load_v = 0x3DC00000u | (16u << 5) | rt; // LDR Qt, [X16]
        emit_u32(out, load_v);
        emit_u32(out, 0x14000003u); // B #12
        emit_u64(out, lit_addr);
        return HookStatus::Ok;
    }

    // 7. Non-PC-relative instruction: copy verbatim
    if (!need(4u)) return HookStatus::PoolExhausted;
    emit_u32(out, insn);
    return HookStatus::Ok;
}

inline void store_code_bytes(uintptr_t addr, const void* bytes, size_t len) noexcept {
    if (len == 4u && (addr & 3u) == 0u) {
        uint32_t insn = 0;
        std::memcpy(&insn, bytes, sizeof(insn));
        __atomic_store_n(reinterpret_cast<uint32_t*>(addr), insn, __ATOMIC_RELEASE);
    } else {
        std::memcpy(reinterpret_cast<void*>(addr), bytes, len);
    }
}

// Write code bytes into target address range.
// Handles MAP_JIT pages (prot==RWX) via JitWriteGuard and __TEXT pages (prot==RX)
// via 16 KiB-aligned mach_vm_protect(RW|COPY -> RX) + sys_icache_invalidate.
bool write_code_bytes(uintptr_t addr, const void* bytes, size_t len) noexcept {
    if (!addr || !bytes || len == 0) return false;

    const size_t page_sz = mts_page_size();
    const uintptr_t page_start = addr & ~(page_sz - 1u);
    const uintptr_t end_addr   = addr + len;
    const uintptr_t page_end   = (end_addr + page_sz - 1u) & ~(page_sz - 1u);
    const mach_vm_size_t prot_len = static_cast<mach_vm_size_t>(page_end - page_start);

    if (g_jit_slab && addr >= reinterpret_cast<uintptr_t>(g_jit_slab) &&
        end_addr <= reinterpret_cast<uintptr_t>(g_jit_slab) + g_jit_size) {
        JitWriteGuard jw;
        store_code_bytes(addr, bytes, len);
        mts_icache_invalidate(reinterpret_cast<void*>(addr), len);
        return true;
    }

    vm_region_basic_info_data_64_t rinfo{};
    mach_vm_address_t raddr = static_cast<mach_vm_address_t>(page_start);
    mach_vm_size_t rsize = 0;
    mach_msg_type_number_t rcnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t robj = MACH_PORT_NULL;
    const kern_return_t rkr = mach_vm_region(
        mach_task_self(), &raddr, &rsize, VM_REGION_BASIC_INFO_64,
        reinterpret_cast<vm_region_info_t>(&rinfo), &rcnt, &robj);
    if (robj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), robj);

    // MAP_JIT regions report R|W|X (0x7); toggle thread write permission instead of mach_vm_protect.
    if (rkr == KERN_SUCCESS &&
        raddr <= static_cast<mach_vm_address_t>(page_start) &&
        (rinfo.protection & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE)) {
        JitWriteGuard jw;
        store_code_bytes(addr, bytes, len);
        mts_icache_invalidate(reinterpret_cast<void*>(addr), len);
        return true;
    }

    // Refuse self-page patching (would revoke X on currently executing code page).
    const uintptr_t self_pc = reinterpret_cast<uintptr_t>(&write_code_bytes);
    if (self_pc >= page_start && self_pc < page_end) {
        return false;
    }

    kern_return_t kr = mach_vm_protect(
        mach_task_self(),
        static_cast<mach_vm_address_t>(page_start),
        prot_len,
        FALSE,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        return false;
    }

    store_code_bytes(addr, bytes, len);

    kern_return_t kr2 = mach_vm_protect(
        mach_task_self(),
        static_cast<mach_vm_address_t>(page_start),
        prot_len,
        FALSE,
        VM_PROT_READ | VM_PROT_EXECUTE);
    mts_icache_invalidate(reinterpret_cast<void*>(addr), len);
    return kr2 == KERN_SUCCESS;
}

bool ranges_overlap_locked(uintptr_t start, size_t len) noexcept {
    const uintptr_t end = start + len;
    for (size_t i = 0; i < g_detour_count; ++i) {
        const auto& r = g_detours[i].record;
        if (!r.installed) continue;
        const uintptr_t rs = r.target_addr;
        const uintptr_t re = rs + r.stolen_len;
        if (start < re && rs < end) return true;
    }
    for (size_t i = 0; i < g_patch_count; ++i) {
        const auto& p = g_patches[i];
        if (!p.installed) continue;
        const uintptr_t ps = p.target_addr;
        const uintptr_t pe = ps + p.len;
        if (start < pe && ps < end) return true;
    }
    return false;
}

HookStatus install_raw_locked(
    uintptr_t      target_addr,
    uintptr_t      detour_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record,
    void**         out_orig_trampoline = nullptr) noexcept
{
    if (!target_addr || !detour_addr || !out_record) {
        return HookStatus::InvalidArg;
    }
    if ((target_addr & 3u) != 0u || (detour_addr & 3u) != 0u) {
        return HookStatus::UnalignedTarget;
    }

    *out_record = HookRecord{};
    out_record->target_addr = target_addr;

    if (expected_sig && expected_sig_len > 0) {
        if (std::memcmp(reinterpret_cast<const void*>(target_addr), expected_sig, expected_sig_len) != 0) {
            out_record->status = HookStatus::SignatureMismatch;
            return HookStatus::SignatureMismatch;
        }
    }

    // Try allocating 16B near bridge + 256B trampoline inside MAP_JIT slab
    constexpr size_t kTrampMax = 256u;
    uint8_t* bridge = static_cast<uint8_t*>(alloc_jit_bytes_locked(target_addr, 16u, 16u));
    uint8_t* tramp  = static_cast<uint8_t*>(alloc_jit_bytes_locked(target_addr, kTrampMax, 16u));
    if (!tramp) {
        out_record->status = HookStatus::NearAllocFailed;
        return HookStatus::NearAllocFailed;
    }

    const bool use_near_4b = bridge && is_in_b26_range(target_addr, reinterpret_cast<uintptr_t>(bridge));
    const uint32_t patch_len = use_near_4b ? 4u : 16u;

    if (ranges_overlap_locked(target_addr, patch_len)) {
        out_record->status = HookStatus::AlreadyHooked;
        return HookStatus::AlreadyHooked;
    }

    // Validate stolen instructions contain no RET
    const auto* src_insns = reinterpret_cast<const uint32_t*>(target_addr);
    const uint32_t n_stolen = patch_len / 4u;
    for (uint32_t k = 0; k < n_stolen; ++k) {
        if (is_arm64_ret(src_insns[k])) {
            out_record->status = HookStatus::RetInPrologue;
            return HookStatus::RetInPrologue;
        }
    }

    std::memcpy(out_record->orig_bytes, reinterpret_cast<const void*>(target_addr), patch_len);
    out_record->stolen_len      = patch_len;
    out_record->used_14byte_jmp = !use_near_4b;

    // Emit near bridge (16B) and relocated trampoline inside MAP_JIT write window
    {
        JitWriteGuard jw;
        if (use_near_4b) {
            uint8_t* bp = bridge;
            emit_abs_jump_x16(bp, detour_addr);
            mts_icache_invalidate(bridge, 16u);
            out_record->entry_stub_addr = reinterpret_cast<uintptr_t>(bridge);
        }

        const uintptr_t reject_start = use_near_4b ? 0u : target_addr;
        const uintptr_t reject_end   = use_near_4b ? 0u : (target_addr + patch_len);
        uint8_t* tp = tramp;
        uint8_t* const t_end = tramp + kTrampMax - 16u;
        for (uint32_t k = 0; k < n_stolen; ++k) {
            uint32_t insn = 0;
            std::memcpy(&insn, out_record->orig_bytes + k * 4u, 4u);
            const HookStatus rs = relocate_one_insn(
                insn, target_addr + k * 4u, tp, t_end, reject_start, reject_end);
            if (rs != HookStatus::Ok) {
                out_record->status = rs;
                return rs;
            }
        }
        emit_abs_jump_x16(tp, target_addr + patch_len);
        mts_icache_invalidate(tramp, static_cast<size_t>(tp - tramp));
        out_record->trampoline_addr = reinterpret_cast<uintptr_t>(tramp);
    }

    // Publish trampoline pointer before patching target bytes so concurrent callers
    // entering the detour immediately after target patching never observe nullptr.
    if (out_orig_trampoline) {
        __atomic_store_n(out_orig_trampoline,
                         reinterpret_cast<void*>(out_record->trampoline_addr),
                         __ATOMIC_RELEASE);
    }

    // Patch target bytes
    uint8_t patch_buf[16] = {};
    if (use_near_4b) {
        const uint32_t b26 = encode_b26(target_addr, reinterpret_cast<uintptr_t>(bridge));
        std::memcpy(patch_buf, &b26, sizeof(b26));
    } else {
        uint8_t* pp = patch_buf;
        emit_abs_jump_x16(pp, detour_addr);
    }

    if (!write_code_bytes(target_addr, patch_buf, patch_len)) {
        if (out_orig_trampoline) {
            __atomic_store_n(out_orig_trampoline, static_cast<void*>(nullptr), __ATOMIC_RELEASE);
        }
        out_record->status = HookStatus::ProtectFailed;
        return HookStatus::ProtectFailed;
    }

    out_record->installed = true;
    out_record->status    = HookStatus::Ok;
    return HookStatus::Ok;
}

} // namespace

const char* hook_status_str(HookStatus s) {
    switch (s) {
        case HookStatus::Ok:                    return "Ok";
        case HookStatus::SignatureMismatch:     return "SignatureMismatch";
        case HookStatus::DecodeFailed:          return "DecodeFailed";
        case HookStatus::ShortBranchInPrologue: return "ShortBranchInPrologue";
        case HookStatus::RetInPrologue:         return "RetInPrologue";
        case HookStatus::NearAllocFailed:       return "NearAllocFailed";
        case HookStatus::RelocationOutOfRange:  return "RelocationOutOfRange";
        case HookStatus::ProtectFailed:         return "ProtectFailed";
        case HookStatus::InvalidArg:            return "InvalidArg";
        case HookStatus::PoolExhausted:         return "PoolExhausted";
        case HookStatus::SkippedInner:          return "SkippedInner";
        case HookStatus::AlreadyHooked:         return "AlreadyHooked";
        case HookStatus::UnalignedTarget:       return "UnalignedTarget";
        case HookStatus::UnsupportedPcRel:      return "UnsupportedPcRel";
        default:                                return "Unknown";
    }
}

DecodedInsn decode_x64_insn(const uint8_t* /*code*/, size_t /*max_len*/) {
    return DecodedInsn{};
}

bool hook_engine_init(uintptr_t near_base) {
    std::lock_guard<MtsLock> g(g_hook_lock);
    if (near_base != 0) {
        g_near_base = near_base;
    }
    return ensure_jit_slab_locked(near_base);
}

HookStatus hook_install_timing(
    uintptr_t /*target_addr*/,
    uint32_t  /*hook_id*/,
    uintptr_t /*enter_thunk_addr*/,
    const uint8_t* /*expected_sig*/,
    size_t         /*expected_sig_len*/,
    HookRecord*    out_record)
{
    if (out_record) out_record->status = HookStatus::DecodeFailed;
    return HookStatus::DecodeFailed;
}

HookStatus hook_install_raw(
    uintptr_t      target_addr,
    uintptr_t      detour_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record)
{
    std::lock_guard<MtsLock> g(g_hook_lock);
    return install_raw_locked(target_addr, detour_addr, expected_sig, expected_sig_len, out_record);
}

bool hook_uninstall(HookRecord* record) {
    if (!record || !record->installed || !record->target_addr || record->stolen_len == 0) {
        return false;
    }
    std::lock_guard<MtsLock> g(g_hook_lock);
    if (!write_code_bytes(record->target_addr, record->orig_bytes, record->stolen_len)) {
        return false;
    }
    record->installed = false;
    return true;
}

void mts_set_hook_logger(MtLogFn log_fn) {
    g_hook_logger = log_fn;
}

bool mts_install_detour(
    const char*    name,
    uintptr_t      target,
    void*          detour_fn,
    void**         out_orig_trampoline,
    const uint8_t* expected_sig,
    size_t         sig_len)
{
    const char* label = name ? name : "unnamed";
    if (!target || !detour_fn || !out_orig_trampoline) {
        hook_logf("DETOUR FAIL %-32s reason=invalid_arg", label);
        return false;
    }
    *out_orig_trampoline = nullptr;

    std::lock_guard<MtsLock> g(g_hook_lock);
    if (g_detour_count >= kMaxDetours) {
        hook_logf("DETOUR FAIL %-32s reason=detour_table_full", label);
        return false;
    }

    ManagedDetour slot{};
    std::snprintf(slot.name, sizeof(slot.name), "%s", label);
    const HookStatus st = install_raw_locked(
        target,
        reinterpret_cast<uintptr_t>(detour_fn),
        expected_sig,
        sig_len,
        &slot.record,
        out_orig_trampoline);
    if (st != HookStatus::Ok) {
        hook_logf("DETOUR FAIL %-32s target=0x%llx status=%s",
                  label, static_cast<unsigned long long>(target), hook_status_str(st));
        return false;
    }

    g_detours[g_detour_count++] = slot;

    hook_logf("DETOUR OK   %-32s target=0x%llx tramp=0x%llx mode=%s (%uB)",
              label,
              static_cast<unsigned long long>(target),
              static_cast<unsigned long long>(slot.record.trampoline_addr),
              slot.record.used_14byte_jmp ? "16B_abs" : "4B_Brel26",
              slot.record.stolen_len);
    return true;
}

bool mts_apply_code_patch(
    const char*    name,
    uintptr_t      target,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t         len)
{
    const char* label = name ? name : "unnamed_patch";
    if (!target || !patch_bytes || len == 0 || len > kMaxPatchBytes || (target & 3u) != 0u) {
        hook_logf("PATCH  FAIL %-32s reason=invalid_arg", label);
        return false;
    }

    std::lock_guard<MtsLock> g(g_hook_lock);
    if (g_patch_count >= kMaxCodePatches) {
        hook_logf("PATCH  FAIL %-32s reason=patch_table_full", label);
        return false;
    }
    if (ranges_overlap_locked(target, len)) {
        hook_logf("PATCH  FAIL %-32s target=0x%llx reason=overlap",
                  label, static_cast<unsigned long long>(target));
        return false;
    }

    const auto* dst = reinterpret_cast<const uint8_t*>(target);
    if (expected_bytes && std::memcmp(dst, expected_bytes, len) != 0) {
        hook_logf("PATCH  FAIL %-32s target=0x%llx reason=signature_mismatch",
                  label, static_cast<unsigned long long>(target));
        return false;
    }

    uint8_t saved[kMaxPatchBytes] = {};
    std::memcpy(saved, dst, len);

    if (!write_code_bytes(target, patch_bytes, len)) {
        hook_logf("PATCH  FAIL %-32s target=0x%llx reason=protect_failed",
                  label, static_cast<unsigned long long>(target));
        return false;
    }

    ManagedCodePatch& p = g_patches[g_patch_count++];
    std::snprintf(p.name, sizeof(p.name), "%s", label);
    p.target_addr = target;
    p.len         = len;
    std::memcpy(p.orig_bytes, saved, len);
    p.installed   = true;

    hook_logf("PATCH  OK   %-32s target=0x%llx len=%zuB",
              label, static_cast<unsigned long long>(target), len);
    return true;
}

void* mts_alloc_near_exec(uintptr_t near_addr, size_t size) {
    std::lock_guard<MtsLock> g(g_hook_lock);
    return alloc_jit_bytes_locked(near_addr, size, 16u);
}

bool mts_is_target_detoured(uintptr_t target) {
    if (!target) return false;
    std::lock_guard<MtsLock> g(g_hook_lock);
    for (size_t i = 0; i < g_detour_count; ++i) {
        if (g_detours[i].record.installed && g_detours[i].record.target_addr == target) {
            return true;
        }
    }
    return false;
}

void mts_uninstall_all_detours() {
    std::lock_guard<MtsLock> g(g_hook_lock);
    for (size_t i = g_detour_count; i > 0; --i) {
        auto& r = g_detours[i - 1].record;
        if (r.installed && r.target_addr && r.stolen_len > 0) {
            write_code_bytes(r.target_addr, r.orig_bytes, r.stolen_len);
            r.installed = false;
        }
    }
    g_detour_count = 0;

    for (size_t i = g_patch_count; i > 0; --i) {
        auto& p = g_patches[i - 1];
        if (p.installed && p.target_addr && p.len > 0) {
            write_code_bytes(p.target_addr, p.orig_bytes, p.len);
            p.installed = false;
        }
    }
    g_patch_count = 0;
}

} // namespace mts
