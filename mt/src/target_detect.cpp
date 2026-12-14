#include "target_detect.h"

#include <cstring>
#include <limits>
#include <windows.h>

namespace mts {

namespace {

static bool is_readable_range(uintptr_t addr, size_t len) noexcept {
    if (addr == 0 || len == 0) {
        return false;
    }
    if (addr > (std::numeric_limits<uintptr_t>::max)() - len) {
        return false;
    }
    uintptr_t cur = addr;
    size_t remaining = len;
    while (remaining > 0) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<const void*>(cur), &mbi, sizeof(mbi)) == 0) {
            return false;
        }
        if (mbi.State != MEM_COMMIT) {
            return false;
        }
        const DWORD prot = mbi.Protect & 0xFFu;
        if (prot == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD) != 0) {
            return false;
        }
        const bool readable =
            prot == PAGE_READONLY ||
            prot == PAGE_READWRITE ||
            prot == PAGE_WRITECOPY ||
            prot == PAGE_EXECUTE_READ ||
            prot == PAGE_EXECUTE_READWRITE ||
            prot == PAGE_EXECUTE_WRITECOPY;
        if (!readable) {
            return false;
        }
        const uintptr_t region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        if (cur < region_base || mbi.RegionSize == 0 ||
            region_base > (std::numeric_limits<uintptr_t>::max)() - mbi.RegionSize) {
            return false;
        }
        const uintptr_t region_end = region_base + mbi.RegionSize;
        if (region_end <= cur) {
            return false;
        }
        const size_t avail = static_cast<size_t>(region_end - cur);
        if (avail >= remaining) {
            return true;
        }
        cur += avail;
        remaining -= avail;
    }
    return true;
}

static bool verify_advance_tick_prologue(
    uintptr_t exe_base,
    uint32_t size_of_image,
    uint32_t rva,
    const uint8_t (&expected_sig)[12]) noexcept
{
    if (size_of_image < rva + sizeof(expected_sig)) {
        return false;
    }
    if (exe_base > (std::numeric_limits<uintptr_t>::max)() - rva) {
        return false;
    }
    const uintptr_t sig_addr = exe_base + rva;
    return is_readable_range(sig_addr, sizeof(expected_sig)) &&
           std::memcmp(reinterpret_cast<const void*>(sig_addr),
                       expected_sig,
                       sizeof(expected_sig)) == 0;
}

} // namespace

const char* stellaris_target_name(StellarisTarget t) noexcept {
    switch (t) {
        case StellarisTarget::V462_9281:   return target_const::kLabelV462;
        case StellarisTarget::V314_B9C5:   return target_const::kLabelV314;
        case StellarisTarget::Unsupported:
        default:                           return target_const::kLabelUnsupported;
    }
}

TargetBuildInfo detect_stellaris_target(uintptr_t exe_base) noexcept {
    TargetBuildInfo info{};
    if (!is_readable_range(exe_base, sizeof(IMAGE_DOS_HEADER))) {
        return info;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe_base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return info;
    }
    if (dos->e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)) ||
        dos->e_lfanew > 0x10000L) {
        return info;
    }

    const uintptr_t nt_addr = exe_base + static_cast<uintptr_t>(dos->e_lfanew);
    if (!is_readable_range(nt_addr, sizeof(IMAGE_NT_HEADERS64))) {
        return info;
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(nt_addr);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return info;
    }

    info.time_date_stamp = nt->FileHeader.TimeDateStamp;
    info.size_of_image   = nt->OptionalHeader.SizeOfImage;

    // 1. Stellaris Circinus v3.14.1592653 (checksum b9c5):
    //    Exact (TimeDateStamp, SizeOfImage, 12B AdvanceTick prologue) 3-factor gate.
    if (info.time_date_stamp == target_const::kV314TimeDateStamp &&
        info.size_of_image == target_const::kV314SizeOfImage &&
        verify_advance_tick_prologue(exe_base,
                                     info.size_of_image,
                                     target_const::kV314AdvanceTickRva,
                                     target_const::kV314AdvanceTickSig)) {
        info.target = StellarisTarget::V314_B9C5;
        info.label  = target_const::kLabelV314;
        return info;
    }

    // 2. Stellaris Corona Borealis v4.6.2 (checksum 9281):
    //    Exact (TimeDateStamp, SizeOfImage, 12B AdvanceTick prologue) 3-factor gate.
    if (info.time_date_stamp == target_const::kV462TimeDateStamp &&
        info.size_of_image == target_const::kV462SizeOfImage &&
        verify_advance_tick_prologue(exe_base,
                                     info.size_of_image,
                                     target_const::kV462AdvanceTickRva,
                                     target_const::kV462AdvanceTickSig)) {
        info.target = StellarisTarget::V462_9281;
        info.label  = target_const::kLabelV462;
        return info;
    }

    info.target = StellarisTarget::Unsupported;
    info.label  = target_const::kLabelUnsupported;
    return info;
}

} // namespace mts
