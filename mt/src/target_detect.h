#pragma once

#include <cstdint>

namespace mts {

enum class StellarisTarget : uint32_t {
    Unsupported     = 0,
    V462_9281       = 1,
    V314_B9C5       = 2,
    V452_9776_MACOS = 3,
};

struct TargetBuildInfo {
    StellarisTarget target          = StellarisTarget::Unsupported;
    uint32_t        time_date_stamp = 0;
    uint32_t        size_of_image   = 0;
    const char*     label           = "Unsupported";
    uint8_t         mach_uuid[16]   = {};
    uint64_t        text_vmsize     = 0;
};

namespace target_const {

inline constexpr uint32_t kV314TimeDateStamp   = 0x67e6baf7u;
inline constexpr uint32_t kV314SizeOfImage     = 0x03011000u;
inline constexpr uint32_t kV314AdvanceTickRva  = 0x00165e10u;

inline constexpr uint32_t kV462MinSizeOfImage  = 0x03500000u; // > 0x03500000u for v4.6.2
inline constexpr uint32_t kV462AdvanceTickRva  = 0x002ee290u;
inline constexpr uint8_t  kV462AdvanceTickSig[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};

inline constexpr const char* kLabelUnsupported = "Unsupported";
inline constexpr const char* kLabelV462        = "Corona Borealis v4.6.2 (9281)";
inline constexpr const char* kLabelV314        = "Circinus v3.14.1592653 (b9c5)";
inline constexpr const char* kLabelV452Macos   = "Cygnus v4.5.2 (9776) macOS ARM64";

// Audited Stellaris Cygnus v4.5.2 (9776) macOS ARM64 Mach-O invariants
inline constexpr uint8_t  kV452MacosUuid[16] = {
    0xE6, 0x48, 0xCE, 0x69, 0x03, 0xFA, 0x34, 0x58,
    0xBC, 0x95, 0x43, 0x4D, 0x57, 0x8F, 0x36, 0xA9
};
inline constexpr uint64_t kV452MacosTextVmSize    = 0x02ff8000ULL;
inline constexpr uint32_t kV452MacosDistMatrixOff = 0x00576dd0u;
inline constexpr uint8_t  kV452MacosDistMatrixSig[16] = {
    0xe9, 0x23, 0xb9, 0x6d, 0xfc, 0x6f, 0x01, 0xa9,
    0xfa, 0x67, 0x02, 0xa9, 0xf8, 0x5f, 0x03, 0xa9
};

} // namespace target_const

// Inspect loaded PE headers at `exe_base` and classify the running Stellaris binary.
// Returns TargetBuildInfo with target == StellarisTarget::Unsupported on any unrecognized
// or malformed PE header (never throws or accesses unmapped memory).
TargetBuildInfo detect_stellaris_target(uintptr_t exe_base) noexcept;

const char* stellaris_target_name(StellarisTarget t) noexcept;

} // namespace mts
