#pragma once

#include "../mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::v314 {

// ============================================================================
// Audited Stellaris Circinus v3.14.1592653 (b9c5) Static UCRT Allocator RVAs
// ============================================================================
// Complete static audit of D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe
// (ImageBase 0x140000000, TimeDateStamp 0x67e6baf7, SizeOfImage 0x03011000,
//  statically linked /MT UCRT, __acrt_heap at RVA 0x02af0a78):
//
// ALL C/C++/Clausewitz heap allocation paths funnel into the 5 UCRT base heap
// functions + 2 aligned functions (the only other HeapAlloc/HeapFree IAT callers
// in .text at 0x01c94950..0x01c94af8 are UCRT's self-contained WinMain UTF-8
// argv initializer):
//
//   - malloc (0x01c63970)        --> _malloc_base    (RVA 0x01c83b40)
//   - calloc (0x01c5ee64)        --> _calloc_base    (RVA 0x01c83a60)
//   - realloc                    --> _realloc_base   (RVA 0x01c85d38)
//   - free (0x01c5ee50)          --> _free_base      (RVA 0x01c83a20; non-null +5 at RVA 0x01c83a25)
//       NOTE: 0x01c83a20 begins with `test rcx, rcx; je +0x37` (short branch at +3).
//       Hooking +5 (0x01c83a25: `push rbx; sub rsp, 0x20; ...`) preserves the fast
//       inline null-return, guarantees non-null RCX at x64 entry ABI, is enclosed in
//       .pdata (0x01c83a20..0x01c83a5d), and has zero short branches/rets in stolen bytes.
//   - _msize_base                --> _msize_base     (RVA 0x01c8a608)
//   - _aligned_malloc            --> _aligned_malloc (RVA 0x01c6d254)
//   - _aligned_free              --> _aligned_free   (RVA 0x01c6d238)
namespace allocator_rva {

inline constexpr uint32_t kAcrtHeapGlobal   = 0x02af0a78u;
inline constexpr uint32_t kFreeBaseEntry    = 0x01c83a20u; // 5B prefix: 48 85 c9 74 37
inline constexpr uint32_t kFreeBaseNonNull  = 0x01c83a25u; // Hook target (+5 past null check)
inline constexpr uint32_t kMallocBase       = 0x01c83b40u;
inline constexpr uint32_t kCallocBase       = 0x01c83a60u;
inline constexpr uint32_t kReallocBase      = 0x01c85d38u;
inline constexpr uint32_t kMsizeBase        = 0x01c8a608u;
inline constexpr uint32_t kAlignedMalloc    = 0x01c6d254u;
inline constexpr uint32_t kAlignedFree      = 0x01c6d238u;

} // namespace allocator_rva

struct AllocatorHookSpec {
    const char* name;
    uint32_t    rva;
    uint8_t     expected_sig[12];
    size_t      sig_len;
};

struct AllocatorStatsSnapshot {
    bool     enabled                = false;
    bool     installed              = false;
    bool     eager_commit           = false;
    bool     purge_decommits        = true;
    bool     low_mem_host           = false;
    uint32_t hooks_installed        = 0;
    uint32_t hooks_failed           = 0;
    int      mimalloc_version       = 0;
    long     purge_delay_ms         = 0;
    long     arena_reserve_mb       = 0;
    uint64_t mi_allocs              = 0;
    uint64_t mi_callocs             = 0;
    uint64_t mi_reallocs            = 0;
    uint64_t fallback_reallocs      = 0;
    uint64_t mi_frees               = 0;
    uint64_t fallback_frees         = 0;
    uint64_t mi_msizes              = 0;
    uint64_t mi_aligned_allocs      = 0;
    uint64_t mi_aligned_frees       = 0;
    uint64_t fallback_aligned_frees = 0;
};

// Target addresses for standalone unit/stress testing of the exact detour handlers.
struct AllocatorCustomTargets {
    uintptr_t free_base_nonnull = 0;
    uintptr_t realloc_base      = 0;
    uintptr_t msize_base        = 0;
    uintptr_t malloc_base       = 0;
    uintptr_t calloc_base       = 0;
    uintptr_t aligned_free      = 0;
    uintptr_t aligned_malloc    = 0;
};

// Inspect audited Stellaris v3.14 hook table (7 entries).
const AllocatorHookSpec* get_stellaris_allocator_hook_specs(size_t* out_count);

// Aggregate zero-contention per-thread allocator telemetry counters.
AllocatorStatsSnapshot get_opt_allocator_stats();

// Standard v3.14 module entry points (contract with mts::v314::v314_dispatch).
OptModuleResult init_opt_allocator(const MtContext& ctx);
void            shutdown_opt_allocator(bool process_terminating);
void            append_opt_allocator_json(char* buf, size_t buf_cap, size_t* pos);
void            opt_allocator_force_purge() noexcept;

// Test helpers used by mt/test/test_v314_alloc_math.cpp to exercise the real detours
// against live Win32-Heap target functions without launching stellaris.exe.
OptModuleResult init_opt_allocator_for_test(const AllocatorCustomTargets& targets,
                                            int purge_delay_ms = 2000,
                                            MtLogFn log_fn = nullptr);
void reset_opt_allocator_for_test();

} // namespace mts::v314
