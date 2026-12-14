#pragma once

#include <cstdint>

namespace mts {

enum class StellarisTarget : uint32_t {
    Unsupported = 0,
    V462_9281   = 1,
    V314_B9C5   = 2,
};

struct TargetBuildInfo {
    StellarisTarget target          = StellarisTarget::Unsupported;
    uint32_t        time_date_stamp = 0;
    uint32_t        size_of_image   = 0;
    const char*     label           = "Unsupported";
};

namespace target_const {

inline constexpr uint32_t kV314TimeDateStamp   = 0x67E6BAF7u;
inline constexpr uint32_t kV314SizeOfImage     = 0x03011000u;
inline constexpr uint32_t kV314AdvanceTickRva  = 0x00165e10u;
inline constexpr uint8_t  kV314AdvanceTickSig[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};

inline constexpr uint32_t kV462TimeDateStamp   = 0x6B12A621u;
inline constexpr uint32_t kV462SizeOfImage     = 0x03A68000u;
inline constexpr uint32_t kV462AdvanceTickRva  = 0x002ee290u;
inline constexpr uint8_t  kV462AdvanceTickSig[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};

inline constexpr const char* kLabelUnsupported = "Unsupported";
inline constexpr const char* kLabelV462        = "Corona Borealis v4.6.2 (9281)";
inline constexpr const char* kLabelV314        = "Circinus v3.14.1592653 (b9c5)";

} // namespace target_const

// Inspect loaded PE headers at `exe_base` and classify the running Stellaris binary.
// Returns TargetBuildInfo with target == StellarisTarget::Unsupported on any unrecognized
// or malformed PE header (never throws or accesses unmapped memory).
TargetBuildInfo detect_stellaris_target(uintptr_t exe_base) noexcept;

const char* stellaris_target_name(StellarisTarget t) noexcept;

} // namespace mts
