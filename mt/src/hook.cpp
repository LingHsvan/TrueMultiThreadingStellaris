#include "hook.h"
#include "mt_module.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <limits>

namespace mts {

const char* hook_status_str(HookStatus s) {
    switch (s) {
        case HookStatus::Ok:                    return "ok";
        case HookStatus::SignatureMismatch:     return "signature_mismatch";
        case HookStatus::DecodeFailed:          return "decode_failed";
        case HookStatus::ShortBranchInPrologue: return "short_branch_in_prologue";
        case HookStatus::RetInPrologue:         return "ret_in_prologue";
        case HookStatus::NearAllocFailed:       return "near_alloc_failed";
        case HookStatus::RelocationOutOfRange:  return "relocation_out_of_range";
        case HookStatus::ProtectFailed:         return "protect_failed";
        case HookStatus::InvalidArg:            return "invalid_arg";
        case HookStatus::PoolExhausted:         return "pool_exhausted";
        case HookStatus::SkippedInner:          return "skipped_inner_hook";
        case HookStatus::AlreadyHooked:         return "already_hooked";
        case HookStatus::UnmappedTarget:        return "unmapped_target";
        default:                                return "unknown";
    }
}

size_t mts_readable_prefix_bytes(uintptr_t addr, size_t max_len) noexcept {
    if (addr == 0 || max_len == 0) {
        return 0;
    }
    const size_t max_before_wrap = (std::numeric_limits<uintptr_t>::max)() - addr;
    const size_t limit = (max_len <= max_before_wrap) ? max_len : max_before_wrap;

    uintptr_t cur = addr;
    size_t total_ok = 0;
    while (total_ok < limit) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<const void*>(cur), &mbi, sizeof(mbi)) == 0) {
            break;
        }
        if (mbi.State != MEM_COMMIT) {
            break;
        }
        const DWORD prot = mbi.Protect & 0xFFu;
        if (prot == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD) != 0) {
            break;
        }
        const bool readable =
            prot == PAGE_READONLY ||
            prot == PAGE_READWRITE ||
            prot == PAGE_WRITECOPY ||
            prot == PAGE_EXECUTE_READ ||
            prot == PAGE_EXECUTE_READWRITE ||
            prot == PAGE_EXECUTE_WRITECOPY;
        if (!readable) {
            break;
        }
        const uintptr_t region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        if (cur < region_base || mbi.RegionSize == 0 ||
            region_base > (std::numeric_limits<uintptr_t>::max)() - mbi.RegionSize) {
            break;
        }
        const uintptr_t region_end = region_base + mbi.RegionSize;
        if (region_end <= cur) {
            break;
        }
        const size_t avail = static_cast<size_t>(region_end - cur);
        const size_t rem = limit - total_ok;
        if (avail >= rem) {
            return limit;
        }
        total_ok += avail;
        cur += avail;
    }
    return total_ok;
}

bool mts_is_readable_range(uintptr_t addr, size_t len) noexcept {
    if (addr == 0 || len == 0) {
        return false;
    }
    if (addr > (std::numeric_limits<uintptr_t>::max)() - len) {
        return false;
    }
    return mts_readable_prefix_bytes(addr, len) == len;
}

namespace {

constexpr size_t kSlabSize       = 64 * 1024; // 64 KiB per executable trampoline slab
constexpr size_t kSlotSize       = 128;       // 32B entry stub + 96B trampoline per hook
constexpr size_t kMaxSlabs       = 16;
constexpr size_t kMaxDetours     = 512;
constexpr size_t kMaxCodePatches = 256;
constexpr size_t kMaxPatchBytes  = 64;

struct TrampolineSlab {
    uint8_t* base     = nullptr;
    size_t   used     = 0;
    size_t   capacity = 0;
};

struct ManagedDetour {
    char       name[64]    = {};
    HookRecord record      = {};
    uint64_t   install_seq = 0;
};

struct ManagedCodePatch {
    char      name[64]                    = {};
    uintptr_t target_addr                 = 0;
    size_t    len                         = 0;
    uint8_t   orig_bytes[kMaxPatchBytes]  = {};
    uint64_t  install_seq                 = 0;
    bool      installed                   = false;
};

TrampolineSlab   g_slabs[kMaxSlabs]           = {};
size_t           g_slab_count                 = 0;
ManagedDetour    g_detours[kMaxDetours]       = {};
size_t           g_detour_count               = 0;
ManagedCodePatch g_code_patches[kMaxCodePatches] = {};
size_t           g_code_patch_count           = 0;
uint64_t         g_install_seq_counter        = 0;
MtLogFn          g_hook_log_fn                = nullptr;
SRWLOCK          g_hook_lock                  = SRWLOCK_INIT;

static void hook_logf(const char* fmt, ...) {
    MtLogFn fn = g_hook_log_fn;
    if (!fn) return;
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    fn("%s", msg);
}

static bool is_within_rel32(uintptr_t from_next_ip, uintptr_t to_addr) {
    int64_t diff = static_cast<int64_t>(to_addr) - static_cast<int64_t>(from_next_ip);
    return diff >= static_cast<int64_t>(std::numeric_limits<int32_t>::min()) &&
           diff <= static_cast<int64_t>(std::numeric_limits<int32_t>::max());
}

static uint8_t* alloc_near_slab(uintptr_t target_addr) {
    SYSTEM_INFO si = {};
    GetSystemInfo(&si);
    const uintptr_t gran     = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
    const uintptr_t min_addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t max_addr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    constexpr uintptr_t kMaxDist = 0x60000000ULL; // 1.5 GiB
    const uintptr_t lo_bound = (target_addr > min_addr + kMaxDist) ? (target_addr - kMaxDist) : min_addr;
    const uintptr_t hi_bound = (target_addr + kMaxDist < max_addr && target_addr + kMaxDist > target_addr)
                                   ? (target_addr + kMaxDist)
                                   : max_addr;

    // 1. Scan downward from target_addr
    uintptr_t probe = (target_addr >= gran) ? ((target_addr - gran) & ~(gran - 1)) : 0;
    while (probe >= lo_bound && probe >= gran) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (!VirtualQuery(reinterpret_cast<void*>(probe), &mbi, sizeof(mbi))) {
            break;
        }
        uintptr_t region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        if (mbi.State == MEM_FREE && mbi.RegionSize >= kSlabSize) {
            uintptr_t region_end = region_base + mbi.RegionSize;
            uintptr_t cand = std::min(probe, region_end - kSlabSize) & ~(gran - 1);
            if (cand >= region_base && cand >= lo_bound && cand + kSlabSize <= region_end) {
                void* p = VirtualAlloc(reinterpret_cast<void*>(cand), kSlabSize,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (p) {
                    std::memset(p, 0xCC, kSlabSize);
                    return static_cast<uint8_t*>(p);
                }
            }
        }
        if (region_base <= gran || region_base <= lo_bound) {
            break;
        }
        probe = (region_base - gran) & ~(gran - 1);
    }

    // 2. Scan upward from target_addr
    probe = (target_addr + gran) & ~(gran - 1);
    while (probe < hi_bound) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (!VirtualQuery(reinterpret_cast<void*>(probe), &mbi, sizeof(mbi))) {
            break;
        }
        uintptr_t region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        uintptr_t region_end  = region_base + mbi.RegionSize;
        if (mbi.State == MEM_FREE && mbi.RegionSize >= kSlabSize) {
            uintptr_t cand = (std::max(probe, region_base) + gran - 1) & ~(gran - 1);
            if (cand + kSlabSize <= region_end && cand < hi_bound) {
                void* p = VirtualAlloc(reinterpret_cast<void*>(cand), kSlabSize,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (p) {
                    std::memset(p, 0xCC, kSlabSize);
                    return static_cast<uint8_t*>(p);
                }
            }
        }
        if (region_end <= probe || region_end >= hi_bound) {
            break;
        }
        probe = region_end;
    }

    return nullptr;
}

static uint8_t* alloc_bytes_near_locked(uintptr_t target_addr, size_t size) {
    size_t aligned = (size + 15u) & ~size_t(15u);
    if (aligned == 0 || aligned > kSlabSize) {
        return nullptr;
    }

    for (size_t i = 0; i < g_slab_count; ++i) {
        TrampolineSlab& s = g_slabs[i];
        if (s.used + aligned <= s.capacity) {
            uintptr_t slot_addr = reinterpret_cast<uintptr_t>(s.base + s.used);
            int64_t diff = static_cast<int64_t>(slot_addr) - static_cast<int64_t>(target_addr);
            if (diff > -0x70000000LL && diff < 0x70000000LL) {
                uint8_t* ptr = s.base + s.used;
                s.used += aligned;
                return ptr;
            }
        }
    }

    if (g_slab_count >= kMaxSlabs) {
        return nullptr;
    }

    uint8_t* new_base = alloc_near_slab(target_addr);
    if (!new_base) {
        return nullptr;
    }

    TrampolineSlab& s = g_slabs[g_slab_count++];
    s.base     = new_base;
    s.used     = aligned;
    s.capacity = kSlabSize;
    return new_base;
}

static uint8_t* alloc_slot_near(uintptr_t target_addr) {
    return alloc_bytes_near_locked(target_addr, kSlotSize);
}

static uint8_t* alloc_slot_any() {
    for (size_t i = 0; i < g_slab_count; ++i) {
        TrampolineSlab& s = g_slabs[i];
        if (s.used + kSlotSize <= s.capacity) {
            uint8_t* ptr = s.base + s.used;
            s.used += kSlotSize;
            return ptr;
        }
    }
    if (g_slab_count >= kMaxSlabs) {
        return nullptr;
    }
    void* p = VirtualAlloc(nullptr, kSlabSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p) {
        return nullptr;
    }
    std::memset(p, 0xCC, kSlabSize);
    TrampolineSlab& s = g_slabs[g_slab_count++];
    s.base     = static_cast<uint8_t*>(p);
    s.used     = kSlotSize;
    s.capacity = kSlabSize;
    return s.base;
}

static bool parse_modrm(const uint8_t* code, size_t max_len, size_t& pos, DecodedInsn& out) {
    if (pos >= max_len) return false;
    uint8_t modrm = code[pos++];
    uint8_t mod   = (modrm >> 6) & 3;
    uint8_t rm    = modrm & 7;

    if (mod == 3) {
        return true;
    }

    if (rm == 4) {
        if (pos >= max_len) return false;
        uint8_t sib = code[pos++];
        uint8_t base = sib & 7;
        if (mod == 0 && base == 5) {
            if (pos + 4 > max_len) return false;
            pos += 4;
            return true;
        }
    } else if (mod == 0 && rm == 5) {
        if (pos + 4 > max_len) return false;
        out.is_rip_rel  = true;
        out.disp_offset = static_cast<uint32_t>(pos);
        pos += 4;
        return true;
    }

    if (mod == 1) {
        if (pos + 1 > max_len) return false;
        pos += 1;
    } else if (mod == 2) {
        if (pos + 4 > max_len) return false;
        pos += 4;
    }
    return true;
}

static HookStatus hook_install_impl(
    uintptr_t      target_addr,
    bool           is_timing,
    uint32_t       hook_id,
    uintptr_t      dest_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record)
{
    if (!target_addr || !dest_addr || !out_record) {
        return HookStatus::InvalidArg;
    }

    *out_record = HookRecord{};
    out_record->target_addr = target_addr;
    out_record->hook_id     = hook_id;

    const uint8_t* target = reinterpret_cast<const uint8_t*>(target_addr);

    if (expected_sig && expected_sig_len > 0) {
        if (!mts_is_readable_range(target_addr, expected_sig_len)) {
            out_record->status = HookStatus::UnmappedTarget;
            return HookStatus::UnmappedTarget;
        }
        if (std::memcmp(target, expected_sig, expected_sig_len) != 0) {
            out_record->status = HookStatus::SignatureMismatch;
            return HookStatus::SignatureMismatch;
        }
    } else if (mts_readable_prefix_bytes(target_addr, 1) == 0) {
        out_record->status = HookStatus::UnmappedTarget;
        return HookStatus::UnmappedTarget;
    }

    AcquireSRWLockExclusive(&g_hook_lock);

    uint8_t* slot = alloc_slot_near(target_addr);
    bool use_14byte = false;
    if (!slot) {
        slot = alloc_slot_any();
        if (!slot) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::NearAllocFailed;
            return HookStatus::NearAllocFailed;
        }
        use_14byte = true;
    }

    const uint32_t min_patch_len = use_14byte ? 14u : 5u;

    DecodedInsn insns[16]   = {};
    uint32_t    offsets[16] = {};
    size_t      insn_count  = 0;
    uint32_t    stolen      = 0;

    while (stolen < min_patch_len) {
        if (insn_count >= 16 || stolen >= 28) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::DecodeFailed;
            return HookStatus::DecodeFailed;
        }
        const size_t avail = mts_readable_prefix_bytes(target_addr + stolen, 32 - stolen);
        if (avail == 0) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::UnmappedTarget;
            return HookStatus::UnmappedTarget;
        }
        DecodedInsn d = decode_x64_insn(target + stolen, avail);
        if (!d.valid || d.len == 0 || d.len > avail) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::DecodeFailed;
            return HookStatus::DecodeFailed;
        }
        if (d.is_short_br) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::ShortBranchInPrologue;
            return HookStatus::ShortBranchInPrologue;
        }
        if (d.is_ret) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::RetInPrologue;
            return HookStatus::RetInPrologue;
        }
        insns[insn_count]   = d;
        offsets[insn_count] = stolen;
        ++insn_count;
        stolen += d.len;
    }

    if (stolen > sizeof(out_record->orig_bytes)) {
        ReleaseSRWLockExclusive(&g_hook_lock);
        out_record->status = HookStatus::DecodeFailed;
        return HookStatus::DecodeFailed;
    }

    std::memcpy(out_record->orig_bytes, target, stolen);
    out_record->stolen_len      = stolen;
    out_record->used_14byte_jmp = use_14byte;

    // Build per-hook entry stub at slot + 0x00 (32 bytes reserved)
    uint8_t* entry_stub = slot;
    if (is_timing) {
        entry_stub[0] = 0x68;
        std::memcpy(entry_stub + 1, &hook_id, 4);
        entry_stub[5] = 0xFF;
        entry_stub[6] = 0x25;
        uint32_t zero = 0;
        std::memcpy(entry_stub + 7, &zero, 4);
        std::memcpy(entry_stub + 11, &dest_addr, 8);
    } else {
        entry_stub[0] = 0xFF;
        entry_stub[1] = 0x25;
        uint32_t zero = 0;
        std::memcpy(entry_stub + 2, &zero, 4);
        std::memcpy(entry_stub + 6, &dest_addr, 8);
    }

    // Build relocated original trampoline at slot + 0x20 (96 bytes reserved)
    uint8_t* tramp = slot + 0x20;
    size_t   tpos  = 0;

    for (size_t i = 0; i < insn_count; ++i) {
        const DecodedInsn& d   = insns[i];
        const uint32_t     off = offsets[i];
        std::memcpy(tramp + tpos, target + off, d.len);

        if (d.is_rip_rel || d.is_rel32_br) {
            int32_t orig_disp = 0;
            std::memcpy(&orig_disp, target + off + d.disp_offset, 4);

            const uintptr_t src_next_ip = target_addr + off + d.len;
            const uintptr_t dst_next_ip = reinterpret_cast<uintptr_t>(tramp + tpos + d.len);
            const int64_t   abs_target  = static_cast<int64_t>(src_next_ip) + static_cast<int64_t>(orig_disp);
            const int64_t   new_disp    = abs_target - static_cast<int64_t>(dst_next_ip);

            if (new_disp < static_cast<int64_t>(std::numeric_limits<int32_t>::min()) ||
                new_disp > static_cast<int64_t>(std::numeric_limits<int32_t>::max())) {
                ReleaseSRWLockExclusive(&g_hook_lock);
                out_record->status = HookStatus::RelocationOutOfRange;
                return HookStatus::RelocationOutOfRange;
            }
            int32_t patched_disp = static_cast<int32_t>(new_disp);
            std::memcpy(tramp + tpos + d.disp_offset, &patched_disp, 4);
        }
        tpos += d.len;
    }

    const uintptr_t resume_addr = target_addr + stolen;
    const uintptr_t jmp_back_ip = reinterpret_cast<uintptr_t>(tramp + tpos);
    if (is_within_rel32(jmp_back_ip + 5, resume_addr)) {
        tramp[tpos] = 0xE9;
        int32_t rel = static_cast<int32_t>(static_cast<int64_t>(resume_addr) - static_cast<int64_t>(jmp_back_ip + 5));
        std::memcpy(tramp + tpos + 1, &rel, 4);
        tpos += 5;
    } else {
        tramp[tpos]     = 0xFF;
        tramp[tpos + 1] = 0x25;
        uint32_t zero   = 0;
        std::memcpy(tramp + tpos + 2, &zero, 4);
        std::memcpy(tramp + tpos + 6, &resume_addr, 8);
        tpos += 14;
    }

    FlushInstructionCache(GetCurrentProcess(), slot, kSlotSize);

    uint8_t patch[32];
    std::memset(patch, 0x90, sizeof(patch));

    const uintptr_t entry_stub_addr = reinterpret_cast<uintptr_t>(entry_stub);
    if (!use_14byte) {
        if (!is_within_rel32(target_addr + 5, entry_stub_addr)) {
            ReleaseSRWLockExclusive(&g_hook_lock);
            out_record->status = HookStatus::RelocationOutOfRange;
            return HookStatus::RelocationOutOfRange;
        }
        patch[0] = 0xE9;
        int32_t rel = static_cast<int32_t>(static_cast<int64_t>(entry_stub_addr) - static_cast<int64_t>(target_addr + 5));
        std::memcpy(patch + 1, &rel, 4);
    } else {
        patch[0] = 0xFF;
        patch[1] = 0x25;
        uint32_t zero = 0;
        std::memcpy(patch + 2, &zero, 4);
        std::memcpy(patch + 6, &entry_stub_addr, 8);
    }

    const bool use_qword_write =
        (stolen <= 8) &&
        ((target_addr & 0xFFFULL) <= (0x1000ULL - 8ULL)) &&
        mts_is_readable_range(target_addr, 8);
    const size_t prot_len = use_qword_write ? 8u : static_cast<size_t>(stolen);

    DWORD old_prot = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(target_addr), prot_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        ReleaseSRWLockExclusive(&g_hook_lock);
        out_record->status = HookStatus::ProtectFailed;
        return HookStatus::ProtectFailed;
    }

    if (use_qword_write) {
        uint64_t qword = 0;
        std::memcpy(&qword, target, 8);
        std::memcpy(&qword, patch, stolen);
        *reinterpret_cast<volatile uint64_t*>(target_addr) = qword;
    } else {
        std::memcpy(reinterpret_cast<void*>(target_addr), patch, stolen);
    }

    DWORD dummy_prot = 0;
    VirtualProtect(reinterpret_cast<void*>(target_addr), prot_len, old_prot, &dummy_prot);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(target_addr), prot_len);

    out_record->entry_stub_addr = entry_stub_addr;
    out_record->trampoline_addr = reinterpret_cast<uintptr_t>(tramp);
    out_record->installed       = true;
    out_record->status          = HookStatus::Ok;

    ReleaseSRWLockExclusive(&g_hook_lock);
    return HookStatus::Ok;
}

static bool hook_uninstall_locked(HookRecord* record) noexcept {
    if (!record || !record->installed || !record->target_addr || record->stolen_len == 0) {
        return false;
    }
    if (!mts_is_readable_range(record->target_addr, record->stolen_len)) {
        return false;
    }
    const bool use_qword_write =
        (record->stolen_len <= 8) &&
        ((record->target_addr & 0xFFFULL) <= (0x1000ULL - 8ULL)) &&
        mts_is_readable_range(record->target_addr, 8);
    const size_t prot_len = use_qword_write ? 8u : static_cast<size_t>(record->stolen_len);

    DWORD old_prot = 0;
    bool ok = false;
    if (VirtualProtect(reinterpret_cast<void*>(record->target_addr), prot_len,
                       PAGE_EXECUTE_READWRITE, &old_prot)) {
        if (use_qword_write) {
            uint64_t qword = 0;
            std::memcpy(&qword, reinterpret_cast<void*>(record->target_addr), 8);
            std::memcpy(&qword, record->orig_bytes, record->stolen_len);
            *reinterpret_cast<volatile uint64_t*>(record->target_addr) = qword;
        } else {
            std::memcpy(reinterpret_cast<void*>(record->target_addr), record->orig_bytes, record->stolen_len);
        }
        DWORD dummy = 0;
        VirtualProtect(reinterpret_cast<void*>(record->target_addr), prot_len, old_prot, &dummy);
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(record->target_addr), prot_len);
        record->installed = false;
        ok = true;
    }
    return ok;
}

static bool code_patch_uninstall_locked(ManagedCodePatch& p) noexcept {
    if (!p.installed || !p.target_addr || p.len == 0) {
        return false;
    }
    if (!mts_is_readable_range(p.target_addr, p.len)) {
        return false;
    }
    DWORD old_prot = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(p.target_addr), p.len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(p.target_addr), p.orig_bytes, p.len);
    DWORD dummy = 0;
    VirtualProtect(reinterpret_cast<void*>(p.target_addr), p.len, old_prot, &dummy);
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(p.target_addr), p.len);
    p.installed = false;
    return true;
}

} // namespace

DecodedInsn decode_x64_insn(const uint8_t* code, size_t max_len) {
    DecodedInsn out{};
    if (!code || max_len == 0) {
        return out;
    }

    size_t pos   = 0;
    bool   op66  = false;
    bool   rex_w = false;

    while (pos < max_len) {
        uint8_t b = code[pos];
        if (b == 0x66) {
            op66 = true;
            ++pos;
        } else if (b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
                   b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E ||
                   b == 0x64 || b == 0x65) {
            ++pos;
        } else {
            break;
        }
    }

    if (pos < max_len && (code[pos] & 0xF0) == 0x40) {
        rex_w = (code[pos] & 0x08) != 0;
        ++pos;
    }

    if (pos >= max_len) {
        return out;
    }

    uint8_t op = code[pos++];

    if (op == 0xC5) {
        if (pos + 2 > max_len) return out;
        ++pos;
        uint8_t vop = code[pos++];
        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (vop == 0x70 || vop == 0xC2 || vop == 0xC4 || vop == 0xC5 || vop == 0xC6) {
            if (pos + 1 > max_len) return out;
            pos += 1;
        }
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }
    if (op == 0xC4) {
        if (pos + 3 > max_len) return out;
        uint8_t b1 = code[pos++];
        ++pos;
        uint8_t vop = code[pos++];
        uint8_t map = b1 & 0x1F;
        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (map == 3 || (map == 1 && (vop == 0x70 || vop == 0xC2 || vop == 0xC4 || vop == 0xC5 || vop == 0xC6))) {
            if (pos + 1 > max_len) return out;
            pos += 1;
        }
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op == 0x0F) {
        if (pos >= max_len) return out;
        uint8_t op2 = code[pos++];

        if (op2 == 0x38 || op2 == 0x3A) {
            if (pos >= max_len) return out;
            ++pos;
            if (!parse_modrm(code, max_len, pos, out)) return out;
            if (op2 == 0x3A) {
                if (pos + 1 > max_len) return out;
                pos += 1;
            }
            out.len   = static_cast<uint32_t>(pos);
            out.valid = true;
            return out;
        }

        if (op2 >= 0x80 && op2 <= 0x8F) {
            if (pos + 4 > max_len) return out;
            out.is_rel32_br = true;
            out.disp_offset = static_cast<uint32_t>(pos);
            pos += 4;
            out.len   = static_cast<uint32_t>(pos);
            out.valid = true;
            return out;
        }

        if (op2 == 0x05 || op2 == 0x07 || op2 == 0x31 || op2 == 0xA2 || op2 == 0x0B ||
            (op2 >= 0xC8 && op2 <= 0xCF)) {
            out.len   = static_cast<uint32_t>(pos);
            out.valid = true;
            return out;
        }

        bool has_imm8 = (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 ||
                         op2 == 0xA4 || op2 == 0xAC || op2 == 0xBA || op2 == 0xC2 ||
                         op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6);

        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (has_imm8) {
            if (pos + 1 > max_len) return out;
            pos += 1;
        }
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if ((op >= 0x50 && op <= 0x5F) || (op >= 0x90 && op <= 0x99) ||
        op == 0x9C || op == 0x9D || op == 0xCC || op == 0xFC || op == 0xFD || op == 0xC9) {
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op == 0xC3 || op == 0xCB) {
        out.is_ret = true;
        out.len    = static_cast<uint32_t>(pos);
        out.valid  = true;
        return out;
    }
    if (op == 0xC2 || op == 0xCA) {
        if (pos + 2 > max_len) return out;
        pos += 2;
        out.is_ret = true;
        out.len    = static_cast<uint32_t>(pos);
        out.valid  = true;
        return out;
    }

    if ((op >= 0x70 && op <= 0x7F) || (op >= 0xE0 && op <= 0xE3) || op == 0xEB) {
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.is_short_br = true;
        out.len         = static_cast<uint32_t>(pos);
        out.valid       = true;
        return out;
    }

    if (op == 0xE8 || op == 0xE9) {
        if (pos + 4 > max_len) return out;
        out.is_rel32_br = true;
        out.disp_offset = static_cast<uint32_t>(pos);
        pos += 4;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op >= 0xA0 && op <= 0xA3) {
        if (pos + 8 > max_len) return out;
        pos += 8;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op >= 0xB0 && op <= 0xB7) {
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op >= 0xB8 && op <= 0xBF) {
        size_t imm = rex_w ? 8 : (op66 ? 2 : 4);
        if (pos + imm > max_len) return out;
        pos += imm;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op == 0x6A) {
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }
    if (op == 0x68) {
        size_t imm = op66 ? 2 : 4;
        if (pos + imm > max_len) return out;
        pos += imm;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op == 0x04 || op == 0x0C || op == 0x14 || op == 0x1C ||
        op == 0x24 || op == 0x2C || op == 0x34 || op == 0x3C || op == 0xA8) {
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }
    if (op == 0x05 || op == 0x0D || op == 0x15 || op == 0x1D ||
        op == 0x25 || op == 0x2D || op == 0x35 || op == 0x3D || op == 0xA9) {
        size_t imm = op66 ? 2 : 4;
        if (pos + imm > max_len) return out;
        pos += imm;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if ((op <= 0x3B && (op & 0x04) == 0) ||
        (op >= 0x84 && op <= 0x8B) || op == 0x8D || op == 0x8F || op == 0x63 ||
        (op >= 0xD0 && op <= 0xD3) || op == 0xFE || op == 0xFF) {
        if (!parse_modrm(code, max_len, pos, out)) return out;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op == 0x80 || op == 0x82 || op == 0x83 || op == 0x6B ||
        op == 0xC0 || op == 0xC1 || op == 0xC6) {
        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (pos + 1 > max_len) return out;
        pos += 1;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op == 0x81 || op == 0x69 || op == 0xC7) {
        if (!parse_modrm(code, max_len, pos, out)) return out;
        size_t imm = op66 ? 2 : 4;
        if (pos + imm > max_len) return out;
        pos += imm;
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    if (op == 0xF6 || op == 0xF7) {
        if (pos >= max_len) return out;
        uint8_t reg = (code[pos] >> 3) & 7;
        if (!parse_modrm(code, max_len, pos, out)) return out;
        if (reg == 0 || reg == 1) {
            size_t imm = (op == 0xF6) ? 1 : (op66 ? 2 : 4);
            if (pos + imm > max_len) return out;
            pos += imm;
        }
        out.len   = static_cast<uint32_t>(pos);
        out.valid = true;
        return out;
    }

    return out;
}

bool hook_engine_init(uintptr_t near_base) {
    AcquireSRWLockExclusive(&g_hook_lock);
    bool ok = true;
    if (g_slab_count == 0 && near_base != 0) {
        uint8_t* p = alloc_near_slab(near_base);
        if (p) {
            g_slabs[g_slab_count].base     = p;
            g_slabs[g_slab_count].used     = 0;
            g_slabs[g_slab_count].capacity = kSlabSize;
            ++g_slab_count;
        } else {
            ok = false;
        }
    }
    ReleaseSRWLockExclusive(&g_hook_lock);
    return ok;
}

HookStatus hook_install_timing(
    uintptr_t      target_addr,
    uint32_t       hook_id,
    uintptr_t      enter_thunk_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record)
{
    return hook_install_impl(target_addr, true, hook_id, enter_thunk_addr,
                             expected_sig, expected_sig_len, out_record);
}

HookStatus hook_install_raw(
    uintptr_t      target_addr,
    uintptr_t      detour_addr,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookRecord*    out_record)
{
    return hook_install_impl(target_addr, false, 0, detour_addr,
                             expected_sig, expected_sig_len, out_record);
}

bool hook_uninstall(HookRecord* record) {
    if (!record || !record->installed || !record->target_addr || record->stolen_len == 0) {
        return false;
    }
    AcquireSRWLockExclusive(&g_hook_lock);
    const bool ok = hook_uninstall_locked(record);
    ReleaseSRWLockExclusive(&g_hook_lock);
    return ok;
}

bool iat_patch(
    HMODULE     module_base,
    const char* dll_name,
    const char* func_name,
    void*       new_fn,
    void**      out_orig_fn)
{
    if (!module_base || !dll_name || !func_name || !new_fn) {
        return false;
    }

    auto* base = reinterpret_cast<uint8_t*>(module_base);
    auto* dos  = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size == 0) return false;

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + imp_dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char* cur_dll = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(cur_dll, dll_name) != 0) {
            continue;
        }
        if (desc->OriginalFirstThunk == 0 || desc->FirstThunk == 0) {
            continue;
        }

        auto* orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->OriginalFirstThunk);
        auto* iat_thunk  = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);

        for (; orig_thunk->u1.AddressOfData != 0; ++orig_thunk, ++iat_thunk) {
            if (IMAGE_SNAP_BY_ORDINAL64(orig_thunk->u1.Ordinal)) {
                continue;
            }
            auto* by_name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + orig_thunk->u1.AddressOfData);
            if (std::strcmp(reinterpret_cast<const char*>(by_name->Name), func_name) != 0) {
                continue;
            }

            DWORD old_prot = 0;
            if (!VirtualProtect(&iat_thunk->u1.Function, sizeof(ULONGLONG), PAGE_READWRITE, &old_prot)) {
                return false;
            }
            if (out_orig_fn) {
                *out_orig_fn = reinterpret_cast<void*>(iat_thunk->u1.Function);
            }
            iat_thunk->u1.Function = reinterpret_cast<ULONGLONG>(new_fn);
            DWORD dummy = 0;
            VirtualProtect(&iat_thunk->u1.Function, sizeof(ULONGLONG), old_prot, &dummy);
            return true;
        }
    }

    return false;
}

// ============================================================================
// Stage 3A Shared Module Helpers (declared in mt_module.h)
// ============================================================================

void mts_set_hook_logger(MtLogFn log_fn) {
    g_hook_log_fn = log_fn;
}

bool mts_is_target_detoured(uintptr_t target) {
    if (!target) return false;
    AcquireSRWLockShared(&g_hook_lock);
    bool found = false;
    for (size_t i = 0; i < g_detour_count; ++i) {
        if (g_detours[i].record.installed && g_detours[i].record.target_addr == target) {
            found = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_hook_lock);
    return found;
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
    if (!target || !detour_fn) {
        hook_logf("DETOUR FAIL %-32s reason=invalid_arg", label);
        return false;
    }
    if (mts_is_target_detoured(target)) {
        hook_logf("DETOUR FAIL %-32s target=0x%llx reason=already_hooked",
                  label, static_cast<unsigned long long>(target));
        return false;
    }

    HookRecord rec{};
    HookStatus st = hook_install_raw(
        target,
        reinterpret_cast<uintptr_t>(detour_fn),
        expected_sig,
        sig_len,
        &rec);

    if (st != HookStatus::Ok) {
        hook_logf("DETOUR FAIL %-32s target=0x%llx reason=%s",
                  label, static_cast<unsigned long long>(target), hook_status_str(st));
        return false;
    }

    if (out_orig_trampoline) {
        *out_orig_trampoline = reinterpret_cast<void*>(rec.trampoline_addr);
    }

    AcquireSRWLockExclusive(&g_hook_lock);
    if (g_detour_count < kMaxDetours) {
        ManagedDetour& d = g_detours[g_detour_count++];
        strncpy_s(d.name, sizeof(d.name), label, _TRUNCATE);
        d.record      = rec;
        d.install_seq = ++g_install_seq_counter;
    }
    ReleaseSRWLockExclusive(&g_hook_lock);

    hook_logf("DETOUR OK   %-32s target=0x%llx tramp=0x%llx stolen=%uB (%s)",
              label,
              static_cast<unsigned long long>(target),
              static_cast<unsigned long long>(rec.trampoline_addr),
              rec.stolen_len,
              rec.used_14byte_jmp ? "14B-abs" : "5B-rel32");
    return true;
}

bool mts_apply_code_patch(
    const char*    name,
    uintptr_t      target,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t         len)
{
    const char* label = name ? name : "unnamed";
    if (!target || !patch_bytes || len == 0) {
        hook_logf("PATCH  FAIL %-32s reason=invalid_arg", label);
        return false;
    }

    if (!mts_is_readable_range(target, len)) {
        hook_logf("PATCH  FAIL %-32s target=0x%llx reason=unmapped_target",
                  label, static_cast<unsigned long long>(target));
        return false;
    }

    auto* dst = reinterpret_cast<uint8_t*>(target);
    if (expected_bytes && std::memcmp(dst, expected_bytes, len) != 0) {
        hook_logf("PATCH  FAIL %-32s target=0x%llx reason=signature_mismatch",
                  label, static_cast<unsigned long long>(target));
        return false;
    }

    AcquireSRWLockExclusive(&g_hook_lock);

    if (!mts_is_readable_range(target, len)) {
        ReleaseSRWLockExclusive(&g_hook_lock);
        hook_logf("PATCH  FAIL %-32s target=0x%llx reason=unmapped_target",
                  label, static_cast<unsigned long long>(target));
        return false;
    }

    uint8_t saved[kMaxPatchBytes] = {};
    if (len <= kMaxPatchBytes) {
        std::memcpy(saved, dst, len);
    }

    DWORD old_prot = 0;
    if (!VirtualProtect(dst, len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        ReleaseSRWLockExclusive(&g_hook_lock);
        hook_logf("PATCH  FAIL %-32s target=0x%llx reason=protect_failed",
                  label, static_cast<unsigned long long>(target));
        return false;
    }

    std::memcpy(dst, patch_bytes, len);

    DWORD dummy = 0;
    VirtualProtect(dst, len, old_prot, &dummy);
    FlushInstructionCache(GetCurrentProcess(), dst, len);

    if (len <= kMaxPatchBytes && g_code_patch_count < kMaxCodePatches) {
        ManagedCodePatch& p = g_code_patches[g_code_patch_count++];
        strncpy_s(p.name, sizeof(p.name), label, _TRUNCATE);
        p.target_addr = target;
        p.len         = len;
        std::memcpy(p.orig_bytes, saved, len);
        p.install_seq = ++g_install_seq_counter;
        p.installed   = true;
    }

    ReleaseSRWLockExclusive(&g_hook_lock);

    hook_logf("PATCH  OK   %-32s target=0x%llx len=%zuB",
              label, static_cast<unsigned long long>(target), len);
    return true;
}

void* mts_alloc_near_exec(uintptr_t near_addr, size_t size) {
    AcquireSRWLockExclusive(&g_hook_lock);
    void* p = alloc_bytes_near_locked(near_addr, size);
    ReleaseSRWLockExclusive(&g_hook_lock);
    return p;
}

bool mts_uninstall_detour(uintptr_t target) noexcept {
    if (!target) {
        return false;
    }
    AcquireSRWLockExclusive(&g_hook_lock);
    bool ok = false;
    for (size_t i = g_detour_count; i > 0; --i) {
        ManagedDetour& d = g_detours[i - 1];
        if (d.record.installed && d.record.target_addr == target) {
            ok = hook_uninstall_locked(&d.record);
            while (g_detour_count > 0 && !g_detours[g_detour_count - 1].record.installed) {
                g_detours[g_detour_count - 1] = ManagedDetour{};
                --g_detour_count;
            }
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_hook_lock);
    return ok;
}

HookTxMark mts_hook_tx_begin() noexcept {
    AcquireSRWLockShared(&g_hook_lock);
    HookTxMark mark{};
    mark.detour_mark     = g_detour_count;
    mark.code_patch_mark = g_code_patch_count;
    ReleaseSRWLockShared(&g_hook_lock);
    return mark;
}

void mts_hook_tx_rollback(HookTxMark mark) noexcept {
    AcquireSRWLockExclusive(&g_hook_lock);
    const size_t d_mark = (mark.detour_mark < g_detour_count) ? mark.detour_mark : g_detour_count;
    const size_t p_mark = (mark.code_patch_mark < g_code_patch_count) ? mark.code_patch_mark : g_code_patch_count;

    while (g_detour_count > d_mark || g_code_patch_count > p_mark) {
        const bool has_d = (g_detour_count > d_mark);
        const bool has_p = (g_code_patch_count > p_mark);
        bool pop_detour = false;
        if (has_d && has_p) {
            pop_detour = (g_detours[g_detour_count - 1].install_seq >=
                          g_code_patches[g_code_patch_count - 1].install_seq);
        } else {
            pop_detour = has_d;
        }

        if (pop_detour) {
            ManagedDetour& d = g_detours[--g_detour_count];
            if (d.record.installed) {
                hook_uninstall_locked(&d.record);
            }
            d = ManagedDetour{};
        } else {
            ManagedCodePatch& p = g_code_patches[--g_code_patch_count];
            if (p.installed) {
                code_patch_uninstall_locked(p);
            }
            p = ManagedCodePatch{};
        }
    }
    ReleaseSRWLockExclusive(&g_hook_lock);
}

void mts_uninstall_all_detours() {
    mts_hook_tx_rollback(HookTxMark{0, 0});
}

bool mts_env_bool(const wchar_t* name, bool default_val) {
    if (!name || name[0] == L'\0') return default_val;
    wchar_t val[32] = {};
    DWORD n = GetEnvironmentVariableW(name, val, static_cast<DWORD>(_countof(val)));
    if (n == 0 || n >= _countof(val)) return default_val;
    if (val[0] == L'1' || val[0] == L'y' || val[0] == L'Y' || val[0] == L't' || val[0] == L'T') {
        return true;
    }
    if (val[0] == L'0' || val[0] == L'n' || val[0] == L'N' || val[0] == L'f' || val[0] == L'F') {
        return false;
    }
    return default_val;
}

int mts_env_int(const wchar_t* name, int default_val) {
    if (!name || name[0] == L'\0') return default_val;
    wchar_t val[64] = {};
    DWORD n = GetEnvironmentVariableW(name, val, static_cast<DWORD>(_countof(val)));
    if (n == 0 || n >= _countof(val)) return default_val;
    wchar_t* end = nullptr;
    long parsed = std::wcstol(val, &end, 10);
    if (end == val) return default_val;
    return static_cast<int>(parsed);
}

void mts_json_appendf(char* buf, size_t buf_cap, size_t* pos, const char* fmt, ...) {
    if (!buf || !pos || *pos + 1 >= buf_cap) return;
    va_list ap;
    va_start(ap, fmt);
    int n = std::vsnprintf(buf + *pos, buf_cap - *pos, fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t adv = static_cast<size_t>(n);
        if (*pos + adv >= buf_cap) {
            *pos = buf_cap - 1;
        } else {
            *pos += adv;
        }
    }
}

static MidTickPreGateFn g_midtick_pregate_fn    = nullptr;
static MidTickPreGateFn g_midtick_s9_pregate_fn = nullptr;

void mts_set_midtick_pregate(MidTickPreGateFn fn) noexcept {
    g_midtick_pregate_fn = fn;
}

void mts_set_midtick_s9_pregate(MidTickPreGateFn fn) noexcept {
    g_midtick_s9_pregate_fn = fn;
}

bool mts_check_midtick_pregate() noexcept {
    MidTickPreGateFn fn6 = g_midtick_pregate_fn;
    if (fn6 && !fn6()) {
        return false;
    }
    MidTickPreGateFn fn9 = g_midtick_s9_pregate_fn;
    if (fn9 && !fn9()) {
        return false;
    }
    return true;
}

void mts_get_hook_slab_stats(
    size_t* out_slab_count,
    size_t* out_committed_bytes,
    size_t* out_used_bytes) noexcept
{
    AcquireSRWLockShared(&g_hook_lock);
    const size_t cnt = g_slab_count;
    size_t committed = 0;
    size_t used      = 0;
    for (size_t i = 0; i < cnt; ++i) {
        committed += g_slabs[i].capacity;
        used      += g_slabs[i].used;
    }
    ReleaseSRWLockShared(&g_hook_lock);

    if (out_slab_count)      *out_slab_count      = cnt;
    if (out_committed_bytes) *out_committed_bytes = committed;
    if (out_used_bytes)      *out_used_bytes      = used;
}

static PeriodicMaintFn   g_periodic_maint_fn      = nullptr;
static volatile LONG64   g_next_periodic_maint_ms = 0;

void mts_set_periodic_maint_cb(PeriodicMaintFn fn) noexcept {
    g_periodic_maint_fn = fn;
    InterlockedExchange64(&g_next_periodic_maint_ms, 0);
}

void mts_poll_periodic_maint() noexcept {
    PeriodicMaintFn fn = g_periodic_maint_fn;
    if (!fn) return;
    const int64_t now_ms  = static_cast<int64_t>(GetTickCount64());
    const int64_t next_ms = g_next_periodic_maint_ms;
    if (now_ms < next_ms) return;
    if (InterlockedCompareExchange64(&g_next_periodic_maint_ms, now_ms + 1000LL, next_ms) == next_ms) {
        fn();
    }
}

bool mts_is_low_mem_mode_explicit() noexcept {
    return mts_env_bool(L"MTS_LOW_MEM_MODE", false);
}

bool mts_is_low_memory_host(uint64_t* out_total_phys_mb) noexcept {
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    uint64_t phys_mb = 0;
    if (GlobalMemoryStatusEx(&ms) && ms.ullTotalPhys > 0) {
        phys_mb = ms.ullTotalPhys / (1024ULL * 1024ULL);
    }
    if (out_total_phys_mb) {
        *out_total_phys_mb = phys_mb;
    }

    wchar_t val[32] = {};
    const DWORD n = GetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", val, static_cast<DWORD>(_countof(val)));
    if (n > 0 && n < _countof(val)) {
        if (val[0] == L'1' || val[0] == L'y' || val[0] == L'Y' || val[0] == L't' || val[0] == L'T') {
            return true;
        }
        if (val[0] == L'0' || val[0] == L'n' || val[0] == L'N' || val[0] == L'f' || val[0] == L'F') {
            return false;
        }
    }
    // Auto-detect <= 18 GiB physical RAM (covers 16 GB desktops & 15.5 GB iGPU/laptop configs).
    return (phys_mb > 0 && phys_mb <= 18432ULL);
}

uint32_t mts_cap_helper_pool_threads(uint32_t default_thr) noexcept {
    if (mts_is_low_mem_mode_explicit() && default_thr > 4u) {
        return 4u;
    }
    return default_thr;
}

} // namespace mts
