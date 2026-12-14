#include "target_detect.h"

#include <cstring>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/machine.h>

namespace mts {

namespace {

static bool is_readable_range(uintptr_t addr, size_t len) noexcept {
    if (addr == 0 || len == 0) {
        return false;
    }
    uintptr_t cur = addr;
    size_t remaining = len;
    while (remaining > 0) {
        mach_vm_address_t region_addr = static_cast<mach_vm_address_t>(cur);
        mach_vm_size_t region_size = 0;
        vm_region_basic_info_data_64_t info{};
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj_name = MACH_PORT_NULL;

        kern_return_t kr = mach_vm_region(
            mach_task_self(),
            &region_addr,
            &region_size,
            VM_REGION_BASIC_INFO_64,
            reinterpret_cast<vm_region_info_t>(&info),
            &count,
            &obj_name);
        if (obj_name != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), obj_name);
        }
        if (kr != KERN_SUCCESS || region_addr > cur) {
            return false;
        }
        if ((info.protection & VM_PROT_READ) == 0) {
            return false;
        }
        const uintptr_t region_end = static_cast<uintptr_t>(region_addr + region_size);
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

} // namespace

const char* stellaris_target_name(StellarisTarget t) noexcept {
    switch (t) {
        case StellarisTarget::V462_9281:       return target_const::kLabelV462;
        case StellarisTarget::V314_B9C5:       return target_const::kLabelV314;
        case StellarisTarget::V452_9776_MACOS: return target_const::kLabelV452Macos;
        case StellarisTarget::Unsupported:
        default:                               return target_const::kLabelUnsupported;
    }
}

TargetBuildInfo detect_stellaris_target(uintptr_t exe_base) noexcept {
    TargetBuildInfo info{};
    if (!is_readable_range(exe_base, sizeof(struct mach_header_64))) {
        return info;
    }

    const auto* mh = reinterpret_cast<const struct mach_header_64*>(exe_base);
    if (mh->magic != MH_MAGIC_64 || mh->filetype != MH_EXECUTE) {
        return info;
    }
    if (mh->cputype != CPU_TYPE_ARM64) {
        return info;
    }
    // Hard gate: never install hooks on arm64e / arm64e.x1 pointer-authenticated slices.
    if ((mh->cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E) {
        return info;
    }
    if (mh->sizeofcmds == 0 || mh->sizeofcmds > 1024u * 1024u) {
        return info;
    }

    const uintptr_t cmds_base = exe_base + sizeof(struct mach_header_64);
    if (!is_readable_range(cmds_base, mh->sizeofcmds)) {
        return info;
    }

    bool have_uuid = false;
    bool have_text = false;
    uint32_t pos = 0;
    for (uint32_t i = 0; i < mh->ncmds; ++i) {
        if (pos + sizeof(struct load_command) > mh->sizeofcmds) {
            return info;
        }
        const auto* lc = reinterpret_cast<const struct load_command*>(cmds_base + pos);
        if (lc->cmdsize < sizeof(struct load_command) || pos + lc->cmdsize > mh->sizeofcmds) {
            return info;
        }

        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            const auto* uc = reinterpret_cast<const struct uuid_command*>(lc);
            std::memcpy(info.mach_uuid, uc->uuid, 16);
            have_uuid = true;
        } else if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const auto* sc = reinterpret_cast<const struct segment_command_64*>(lc);
            if (std::strncmp(sc->segname, SEG_TEXT, 16) == 0) {
                info.text_vmsize   = sc->vmsize;
                info.size_of_image = static_cast<uint32_t>(sc->vmsize);
                have_text = true;
            }
        }

        pos += lc->cmdsize;
    }

    if (!have_uuid || !have_text) {
        return info;
    }

    if (std::memcmp(info.mach_uuid, target_const::kV452MacosUuid, 16) == 0 &&
        info.text_vmsize == target_const::kV452MacosTextVmSize) {
        const uintptr_t sig_addr = exe_base + target_const::kV452MacosDistMatrixOff;
        if (info.text_vmsize >= target_const::kV452MacosDistMatrixOff + sizeof(target_const::kV452MacosDistMatrixSig) &&
            is_readable_range(sig_addr, sizeof(target_const::kV452MacosDistMatrixSig)) &&
            std::memcmp(reinterpret_cast<const void*>(sig_addr),
                        target_const::kV452MacosDistMatrixSig,
                        sizeof(target_const::kV452MacosDistMatrixSig)) == 0) {
            info.target = StellarisTarget::V452_9776_MACOS;
            info.label  = target_const::kLabelV452Macos;
            return info;
        }
    }

    info.target = StellarisTarget::Unsupported;
    info.label  = target_const::kLabelUnsupported;
    return info;
}

} // namespace mts
