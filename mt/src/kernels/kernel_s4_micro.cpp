#include "../opt_s4_micro.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace mts {

#include "s4_micro_kernel.inl"

} // namespace mts
