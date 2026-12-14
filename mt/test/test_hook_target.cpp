#include <cstdint>

// Separate Mach-O image target so test_hook exercises genuine cross-dylib
// 16 KiB __TEXT page mach_vm_protect(RW|COPY -> RX) detouring.
extern "C" __attribute__((visibility("default"), noinline))
uint64_t mts_test_arm64_target(uint64_t a, uint64_t b) {
    uint64_t x0 = a * 13ULL;
    uint64_t x1 = b * 7ULL;
    uint64_t x2 = (x0 ^ 0x55ULL) ^ 0x55ULL;
    uint64_t x3 = (x1 + 3ULL) - 3ULL;
    volatile uint64_t res = x2 + x3 + 5ULL;
    return res;
}
