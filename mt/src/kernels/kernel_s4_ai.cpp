#include "../opt_s4_ai.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace mts {

#include "s4_ai_kernel.inl"

} // namespace mts
