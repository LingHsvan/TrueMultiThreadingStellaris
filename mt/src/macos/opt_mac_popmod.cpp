// ============================================================================
// Stage M3A: macOS arm64 Stage 8A Lazy Pop-Modifier Tree &
//            4x2 Unrolled ARM NEON CModifier / CModifierNode Kernels
// Target:    Stellaris v4.6.2 ("9281") Mach-O arm64
//            LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2
// ============================================================================

#include "opt_mac_popmod.h"

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#if defined(__APPLE__)
#include <pthread.h>
#include <sys/mman.h>
#endif

namespace mts::mac {
namespace {

using namespace popmod;

// ============================================================================
// 1. Disassembly-Verified Hook RVAs & 12-Byte Prologues (stellaris_arm64)
// ============================================================================

// Group A: 4x2 Unrolled ARM NEON Lookups & CModifier / CModifierNode Kernels
inline constexpr uintptr_t kRvaShipModDualLookup = 0x01344638u;
inline constexpr uint8_t   kSigShipModDualLookup[12] = {
    0x28, 0x1C, 0x40, 0xB9, 0x1F, 0x05, 0x00, 0x71, 0x2B, 0x01, 0x00, 0x54
}; // ldr w8, [x1, #0x1c]; cmp w8, #1; b.lt +0x24

inline constexpr uintptr_t kRvaModifierValueLookup = 0x00D81B30u;
inline constexpr uint8_t   kSigModifierValueLookup[12] = {
    0x08, 0x1C, 0x40, 0xB9, 0x1F, 0x05, 0x00, 0x71, 0x2B, 0x01, 0x00, 0x54
}; // ldr w8, [x0, #0x1c]; cmp w8, #1; b.lt +0x24

inline constexpr uintptr_t kRvaModAddEntryUnscaled = 0x000A1480u;
inline constexpr uint8_t   kSigModAddEntryUnscaled[12] = {
    0xFF, 0xC3, 0x01, 0xD1, 0xFC, 0x6F, 0x01, 0xA9, 0xFA, 0x67, 0x02, 0xA9
}; // sub sp, sp, #0x70; stp x28, x27, [sp, #0x10]; stp x26, x25, [sp, #0x20]

inline constexpr uintptr_t kRvaModAddEntryScaled = 0x000A9474u;
inline constexpr uint8_t   kSigModAddEntryScaled[12] = {
    0xFF, 0xC3, 0x01, 0xD1, 0xFC, 0x6F, 0x01, 0xA9, 0xFA, 0x67, 0x02, 0xA9
}; // sub sp, sp, #0x70; stp x28, x27, [sp, #0x10]; stp x26, x25, [sp, #0x20]

inline constexpr uintptr_t kRvaModAddModifier = 0x000A91C8u;
inline constexpr uint8_t   kSigModAddModifier[12] = {
    0xFF, 0x03, 0x02, 0xD1, 0xFC, 0x6F, 0x02, 0xA9, 0xFA, 0x67, 0x03, 0xA9
}; // sub sp, sp, #0x80; stp x28, x27, [sp, #0x20]; stp x26, x25, [sp, #0x30]

inline constexpr uintptr_t kRvaModCopyScaled = 0x00079C58u;
inline constexpr uint8_t   kSigModCopyScaled[12] = {
    0xFF, 0xC3, 0x02, 0xD1, 0xE9, 0x23, 0x04, 0x6D, 0xFC, 0x6F, 0x05, 0xA9
}; // sub sp, sp, #0xb0; stp d9, d8, [sp, #0x40]; stp x28, x27, [sp, #0x50]

inline constexpr uintptr_t kRvaModClear = 0x00A829D0u;
inline constexpr uint8_t   kSigModClear[12] = {
    0xF6, 0x57, 0xBD, 0xA9, 0xF4, 0x4F, 0x01, 0xA9, 0xFD, 0x7B, 0x02, 0xA9
}; // stp x22, x21, [sp, #-0x30]!; stp x20, x19, [sp, #0x10]; stp x29, x30, [sp, #0x20]

inline constexpr uintptr_t kRvaModNodeAddChild = 0x000A9730u;
inline constexpr uint8_t   kSigModNodeAddChild[12] = {
    0xF8, 0x5F, 0xBC, 0xA9, 0xF6, 0x57, 0x01, 0xA9, 0xF4, 0x4F, 0x02, 0xA9
}; // stp x24, x23, [sp, #-0x40]!; stp x22, x21, [sp, #0x10]; stp x20, x19, [sp, #0x20]

inline constexpr uintptr_t kRvaModNodeAddScaledChild = 0x000A9980u;
inline constexpr uint8_t   kSigModNodeAddScaledChild[12] = {
    0xF8, 0x5F, 0xBC, 0xA9, 0xF6, 0x57, 0x01, 0xA9, 0xF4, 0x4F, 0x02, 0xA9
}; // stp x24, x23, [sp, #-0x40]!; stp x22, x21, [sp, #0x10]; stp x20, x19, [sp, #0x20]

// Group B: All-or-Nothing Stage 8A Lazy Pop-Modifier Tree + 12 UI Readers
inline constexpr uintptr_t kRvaPopGroupRebuildMod = 0x00B57508u;
inline constexpr uint8_t   kSigPopGroupRebuildMod[12] = {
    0xE9, 0x23, 0xB9, 0x6D, 0xFC, 0x6F, 0x01, 0xA9, 0xFA, 0x67, 0x02, 0xA9
}; // stp d9, d8, [sp, #-0x70]!; stp x28, x27, [sp, #0x10]; stp x26, x25, [sp, #0x20]

inline constexpr uintptr_t kRvaTooltipGetTooltip = 0x0016A66Cu; // slot 0: mod in x0, sret in x8
inline constexpr uint8_t   kSigTooltipGetTooltip[12] = {
    0xFC, 0x6F, 0xBA, 0xA9, 0xFA, 0x67, 0x01, 0xA9, 0xF8, 0x5F, 0x02, 0xA9
};

inline constexpr uintptr_t kRvaTooltipSingleOuter = 0x000759DCu; // slot 1: mod in x0, sret in x8
inline constexpr uint8_t   kSigTooltipSingleOuter[12] = {
    0xFF, 0x43, 0x02, 0xD1, 0xFC, 0x6F, 0x03, 0xA9, 0xFA, 0x67, 0x04, 0xA9
};

inline constexpr uintptr_t kRvaTooltipSingleInner = 0x0007BCC8u; // slot 2: mod in x0, sret in x8
inline constexpr uint8_t   kSigTooltipSingleInner[12] = {
    0xFF, 0x83, 0x04, 0xD1, 0xFC, 0x6F, 0x0C, 0xA9, 0xFA, 0x67, 0x0D, 0xA9
};

inline constexpr uintptr_t kRvaTooltipFormattedOuter = 0x0010667Cu; // slot 3: mod in x0
inline constexpr uint8_t   kSigTooltipFormattedOuter[12] = {
    0xFC, 0x6F, 0xBA, 0xA9, 0xFA, 0x67, 0x01, 0xA9, 0xF8, 0x5F, 0x02, 0xA9
};

inline constexpr uintptr_t kRvaTooltipFormattedInner = 0x0010AADCu; // slot 4: mod in x0
inline constexpr uint8_t   kSigTooltipFormattedInner[12] = {
    0xFF, 0x43, 0x02, 0xD1, 0xFC, 0x6F, 0x03, 0xA9, 0xFA, 0x67, 0x04, 0xA9
};

inline constexpr uintptr_t kRvaTooltipCategoryEntries = 0x002F14A4u; // slot 5: mod in x0
inline constexpr uint8_t   kSigTooltipCategoryEntries[12] = {
    0xFF, 0x03, 0x03, 0xD1, 0xFC, 0x6F, 0x06, 0xA9, 0xFA, 0x67, 0x07, 0xA9
};

inline constexpr uintptr_t kRvaTooltipFullChild = 0x007B483Cu; // slot 6: mod in x0, sret in x8
inline constexpr uint8_t   kSigTooltipFullChild[12] = {
    0xFF, 0x83, 0x03, 0xD1, 0xFC, 0x6F, 0x08, 0xA9, 0xFA, 0x67, 0x09, 0xA9
};

inline constexpr uintptr_t kRvaTooltipContributory = 0x009283C4u; // slot 7: mod in x0, sret in x8
inline constexpr uint8_t   kSigTooltipContributory[12] = {
    0xFF, 0xC3, 0x03, 0xD1, 0xFC, 0x6F, 0x09, 0xA9, 0xFA, 0x67, 0x0A, 0xA9
};

inline constexpr uintptr_t kRvaTooltipEconMult1 = 0x01DE7044u; // slot 8: mod in x2
inline constexpr uint8_t   kSigTooltipEconMult1[12] = {
    0xFF, 0x03, 0x02, 0xD1, 0xFC, 0x6F, 0x02, 0xA9, 0xFA, 0x67, 0x03, 0xA9
};

inline constexpr uintptr_t kRvaTooltipEconMult2 = 0x01DE74C8u; // slot 9: mod in x2
inline constexpr uint8_t   kSigTooltipEconMult2[12] = {
    0xFF, 0x03, 0x02, 0xD1, 0xFC, 0x6F, 0x02, 0xA9, 0xFA, 0x67, 0x03, 0xA9
};

inline constexpr uintptr_t kRvaTooltipEconAdd1 = 0x01DE7944u; // slot 10: mod in x3
inline constexpr uint8_t   kSigTooltipEconAdd1[12] = {
    0xFF, 0x83, 0x02, 0xD1, 0xFC, 0x6F, 0x04, 0xA9, 0xFA, 0x67, 0x05, 0xA9
};

inline constexpr uintptr_t kRvaTooltipEconAdd2 = 0x01DE7CECu; // slot 11: mod in x3
inline constexpr uint8_t   kSigTooltipEconAdd2[12] = {
    0xFF, 0x83, 0x02, 0xD1, 0xFC, 0x6F, 0x04, 0xA9, 0xFA, 0x67, 0x05, 0xA9
};

// ----------------------------------------------------------------------------
// Non-hooked global & helper offsets in stellaris_arm64 (exe_base + offset)
// ----------------------------------------------------------------------------
inline constexpr uintptr_t kGlobalOffModDefsPtr       = 0x035A9A88u; // CModifierDef**
inline constexpr uintptr_t kGlobalOffModNodeMgrPtr    = 0x035A9F00u; // CModifierNodeManager**
inline constexpr uintptr_t kGlobalOffEmptyRefString   = 0x035AA0B8u; // CRefString sentinel object
inline constexpr uintptr_t kGlobalOffPopGroupPoolPtr  = 0x035AC2E8u; // CEntityPool<CPopGroup>**
inline constexpr uintptr_t kGlobalOffNullPopGroupPtr  = 0x035AC2F0u; // const CPopGroup**

inline constexpr uintptr_t kFnOffBaseModIsEmpty       = 0x00079690u; // CModifier::IsEmpty (vfn[9])
inline constexpr uintptr_t kFnOffNoopModRelease       = 0x000797ECu; // CModifier::Release (vfn[12]: ret)
inline constexpr uintptr_t kFnOffPooledModRelease     = 0x0007A1D0u; // CPooledModifier::Release (vfn[12])
inline constexpr uintptr_t kFnOffModNodeEnsureUpdated = 0x000993D4u; // CModifierNode::EnsureUpdated
inline constexpr uintptr_t kFnOffModNodeMarkDirty     = 0x00048D60u; // CModifierNode::MarkDirty
inline constexpr uintptr_t kFnOffModNodeRegChildLink  = 0x000A98BCu; // CModifierNode::RegisterChildLink
inline constexpr uintptr_t kFnOffPdxMutexLock         = 0x02795414u; // CPdxMutex::Lock
inline constexpr uintptr_t kFnOffPdxMutexUnlock       = 0x0279541Cu; // CPdxMutex::Unlock

// ============================================================================
// 2. Per-Thread 128-Byte Cache-Line-Padded Telemetry
// ============================================================================

inline constexpr uint32_t kMaxStatThreads = 128u;

struct alignas(kAppleCacheLine) ThreadStatsSlot {
    uint64_t dual_lookup_calls              = 0;
    uint64_t single_lookup_calls            = 0;
    uint64_t add_entry_unscaled_calls       = 0;
    uint64_t add_entry_scaled_calls         = 0;
    uint64_t add_entry_hits                 = 0;
    uint64_t add_entry_inline_appends       = 0;
    uint64_t add_entry_growth_fallbacks     = 0;
    uint64_t add_mod_calls                  = 0;
    uint64_t add_mod_fast_notrack           = 0;
    uint64_t copy_scaled_calls              = 0;
    uint64_t copy_scaled_neon_bulk          = 0;
    uint64_t clear_calls                    = 0;
    uint64_t clear_devirt_noops             = 0;
    uint64_t clear_devirt_pooled            = 0;
    uint64_t add_child_node_calls           = 0;
    uint64_t add_child_leaf_skips           = 0;
    uint64_t add_scaled_child_calls         = 0;
    uint64_t add_scaled_leaf_skips          = 0;
    uint64_t lazy_rebuilds_elided           = 0;
    uint64_t lazy_rebuilds_fallback         = 0;
    uint64_t lazy_tooltip_materializations  = 0;
    uint64_t lazy_sim_restores              = 0;
    uint64_t verify_checks                  = 0;
    uint64_t verify_mismatches              = 0;
    uint32_t in_materialize                 = 0;
    uint32_t in_shadow_verify               = 0;
};
static_assert(sizeof(ThreadStatsSlot) % kAppleCacheLine == 0u,
              "ThreadStatsSlot must be an exact multiple of 128B Apple cache line");

alignas(kAppleCacheLine) ThreadStatsSlot g_stat_slots[kMaxStatThreads];
alignas(kAppleCacheLine) std::atomic<uint32_t> g_stat_slot_count{0u};
thread_local ThreadStatsSlot* tl_stat_slot = nullptr;

inline ThreadStatsSlot* get_thread_stats() noexcept {
    ThreadStatsSlot* s = tl_stat_slot;
    if (__builtin_expect(s != nullptr, 1)) {
        return s;
    }
    uint32_t idx = g_stat_slot_count.fetch_add(1u, std::memory_order_relaxed);
    if (idx >= kMaxStatThreads) {
        idx = kMaxStatThreads - 1u;
    }
    s = &g_stat_slots[idx];
    tl_stat_slot = s;
    return s;
}

// ============================================================================
// 3. Module Runtime State & Lazy Pop-Modifier Tables
// ============================================================================

using ShipDualLookupFn     = int64_t (*)(const void*, const void*, int32_t);
using ModValueLookupFn     = int64_t (*)(const void*, int32_t);
using AddEntryUnscaledFn   = void (*)(void*, const void*);
using AddEntryScaledFn     = void (*)(void*, const void*, int64_t);
using AddModifierFn        = void (*)(void*, const void*, void*, int64_t, uint32_t, uint32_t, const void*);
using CopyScaledFn         = void (*)(void*, const void*, int64_t, uint32_t, uint32_t);
using ClearModFn           = void (*)(void*, void*);
using ReserveModFn         = void (*)(void*, int32_t, int32_t);
using IsEmptyModFn         = uint32_t (*)(const void*);
using ReleaseModFn         = void (*)(void*, void*);
using RefStrReleaseFn      = void (*)(void*);
using RefStrAddRefFn       = void* (*)(void*);
using AddChildNodeFn       = void (*)(void*, void*, int64_t, uint32_t);
using AddScaledChildFn     = void (*)(void*, const void*, int64_t, uint32_t);
using RebuildPopGroupModFn = void (*)(void*, void*);
using EnsureUpdatedFn      = void (*)(void*);
using MarkDirtyFn          = void (*)(void*, uint32_t);
using RegChildLinkFn       = void (*)(void*, void*);
using MutexFn              = void (*)(void*);

struct alignas(kAppleCacheLine) PopmodState {
    uintptr_t            exe_base                 = 0;
    MacLogFn             log_fn                   = nullptr;
    bool                 installed                = false;
    bool                 lookup_active            = false;
    bool                 modops_active            = false;
    bool                 lazy_active              = false;
    bool                 verify_enabled           = false;
    bool                 test_mode                = false;

    // Resolved engine helper pointers (live exe_base + offset or hermetic overrides)
    void*                fn_base_is_empty         = nullptr;
    void*                fn_noop_release          = nullptr;
    void*                fn_pooled_release        = nullptr;
    const void*          empty_ref_string         = nullptr;
    EnsureUpdatedFn      fn_ensure_updated        = nullptr;
    MarkDirtyFn          fn_mark_dirty            = nullptr;
    RegChildLinkFn       fn_register_child_link   = nullptr;
    MutexFn              fn_mutex_lock            = nullptr;
    MutexFn              fn_mutex_unlock          = nullptr;

    // Hermetic global overrides (used only when test_mode == true)
    uint8_t*             test_mod_defs_base       = nullptr;
    uint8_t*             test_mod_node_mgr        = nullptr;
    uint8_t*             test_popgroup_pool       = nullptr;
    const void*          test_popgroup_null       = nullptr;

    // Original trampolines
    ShipDualLookupFn     orig_ship_dual_lookup    = nullptr;
    ModValueLookupFn     orig_mod_value_lookup    = nullptr;
    AddEntryUnscaledFn   orig_add_entry_unscaled  = nullptr;
    AddEntryScaledFn     orig_add_entry_scaled    = nullptr;
    AddModifierFn        orig_add_modifier        = nullptr;
    CopyScaledFn         orig_copy_scaled         = nullptr;
    ClearModFn           orig_mod_clear           = nullptr;
    AddChildNodeFn       orig_add_child_node      = nullptr;
    AddScaledChildFn     orig_add_scaled_child    = nullptr;
    RebuildPopGroupModFn orig_rebuild_popgroup    = nullptr;
};

PopmodState g_pm{};

// Stage 8A Lazy Pop-Modifier Slot & Lock-Free Pointer->Slot Map
// Allocated via Darwin anonymous mmap (16 KiB demand-paged VM; untouched pages cost 0 RSS).
inline constexpr uint32_t kMaxPopGroupSlots = 262144u; // 2^18 slots (2 MiB virtual)
inline constexpr uint32_t kModHashCap       = 262144u; // 2^18 open-addressing buckets
inline constexpr uint32_t kModHashMask      = kModHashCap - 1u;
inline constexpr uint32_t kModHashMaxProbes = 128u;

std::atomic<uint64_t>*  g_elided_slots = nullptr;
std::atomic<uintptr_t>* g_mod_keys     = nullptr;
std::atomic<uint32_t>*  g_mod_vals     = nullptr;
alignas(kAppleCacheLine) std::atomic<uint32_t> g_mod_map_overflow{0u};

inline void* alloc_anon_table(size_t byte_len) noexcept {
#if defined(__APPLE__)
    void* p = ::mmap(nullptr, byte_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    return (p == MAP_FAILED) ? nullptr : p;
#else
    void* p = std::calloc(1u, byte_len);
    return p;
#endif
}

inline void free_anon_table(void* ptr, size_t byte_len) noexcept {
    if (!ptr) {
        return;
    }
#if defined(__APPLE__)
    ::munmap(ptr, byte_len);
#else
    (void)byte_len;
    std::free(ptr);
#endif
}

inline bool allocate_lazy_tables() noexcept {
    if (g_elided_slots && g_mod_keys && g_mod_vals) {
        return true;
    }
    const size_t slots_bytes = static_cast<size_t>(kMaxPopGroupSlots) * sizeof(std::atomic<uint64_t>);
    const size_t keys_bytes  = static_cast<size_t>(kModHashCap) * sizeof(std::atomic<uintptr_t>);
    const size_t vals_bytes  = static_cast<size_t>(kModHashCap) * sizeof(std::atomic<uint32_t>);

    g_elided_slots = static_cast<std::atomic<uint64_t>*>(alloc_anon_table(slots_bytes));
    g_mod_keys     = static_cast<std::atomic<uintptr_t>*>(alloc_anon_table(keys_bytes));
    g_mod_vals     = static_cast<std::atomic<uint32_t>*>(alloc_anon_table(vals_bytes));
    g_mod_map_overflow.store(0u, std::memory_order_relaxed);

    if (!g_elided_slots || !g_mod_keys || !g_mod_vals) {
        free_anon_table(g_elided_slots, slots_bytes);
        free_anon_table(g_mod_keys, keys_bytes);
        free_anon_table(g_mod_vals, vals_bytes);
        g_elided_slots = nullptr;
        g_mod_keys     = nullptr;
        g_mod_vals     = nullptr;
        return false;
    }
    return true;
}

inline void release_lazy_tables() noexcept {
    free_anon_table(g_elided_slots, static_cast<size_t>(kMaxPopGroupSlots) * sizeof(std::atomic<uint64_t>));
    free_anon_table(g_mod_keys,     static_cast<size_t>(kModHashCap) * sizeof(std::atomic<uintptr_t>));
    free_anon_table(g_mod_vals,     static_cast<size_t>(kModHashCap) * sizeof(std::atomic<uint32_t>));
    g_elided_slots = nullptr;
    g_mod_keys     = nullptr;
    g_mod_vals     = nullptr;
    g_mod_map_overflow.store(0u, std::memory_order_relaxed);
}

inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

inline uint64_t encode_elided_tag(uint32_t handle, const void* pg) noexcept {
    const uint64_t ptr_sig = (mix64(reinterpret_cast<uintptr_t>(pg)) & 0x7FFFFFFFULL) | 0x80000000ULL;
    return (ptr_sig << 32) | static_cast<uint64_t>(handle);
}

inline void mod_map_upsert(uintptr_t mod_addr, uint32_t slot_idx) noexcept {
    if (!g_mod_keys || !g_mod_vals || mod_addr == 0u) {
        return;
    }
    const uint32_t encoded_val = slot_idx + 1u;
    uint32_t idx = static_cast<uint32_t>(mix64(static_cast<uint64_t>(mod_addr))) & kModHashMask;
    for (uint32_t probe = 0; probe < kModHashMaxProbes; ++probe) {
        uintptr_t cur_key = g_mod_keys[idx].load(std::memory_order_acquire);
        if (cur_key == mod_addr) {
            // Read-before-write keeps Apple Silicon 128B L2 cache lines in Shared state
            if (g_mod_vals[idx].load(std::memory_order_relaxed) != encoded_val) {
                g_mod_vals[idx].store(encoded_val, std::memory_order_release);
            }
            return;
        }
        if (cur_key == 0u) {
            uintptr_t expected = 0u;
            if (g_mod_keys[idx].compare_exchange_strong(
                    expected, mod_addr, std::memory_order_acq_rel, std::memory_order_acquire))
            {
                g_mod_vals[idx].store(encoded_val, std::memory_order_release);
                return;
            }
            if (expected == mod_addr) {
                if (g_mod_vals[idx].load(std::memory_order_relaxed) != encoded_val) {
                    g_mod_vals[idx].store(encoded_val, std::memory_order_release);
                }
                return;
            }
        }
        idx = (idx + 1u) & kModHashMask;
    }
    g_mod_map_overflow.store(1u, std::memory_order_release);
}

inline bool mod_map_lookup(uintptr_t mod_addr, uint32_t* out_slot_idx) noexcept {
    if (!g_mod_keys || !g_mod_vals || mod_addr == 0u) {
        return false;
    }
    uint32_t idx = static_cast<uint32_t>(mix64(static_cast<uint64_t>(mod_addr))) & kModHashMask;
    for (uint32_t probe = 0; probe < kModHashMaxProbes; ++probe) {
        const uintptr_t cur_key = g_mod_keys[idx].load(std::memory_order_acquire);
        if (cur_key == 0u) {
            return false;
        }
        if (cur_key == mod_addr) {
            const uint32_t v = g_mod_vals[idx].load(std::memory_order_acquire);
            if (v == 0u) {
                return false;
            }
            *out_slot_idx = v - 1u;
            return true;
        }
        idx = (idx + 1u) & kModHashMask;
    }
    return false;
}

// ============================================================================
// 4. Global Pointer Resolvers (Live Mach-O Globals or Hermetic Test Overrides)
// ============================================================================

inline uint8_t* resolve_mod_defs_mutable() noexcept {
    if (__builtin_expect(g_pm.test_mode, 0)) {
        return g_pm.test_mod_defs_base;
    }
    if (!g_pm.exe_base) {
        return nullptr;
    }
    return *reinterpret_cast<uint8_t* const*>(g_pm.exe_base + kGlobalOffModDefsPtr);
}

inline const uint8_t* resolve_mod_defs_const() noexcept {
    return resolve_mod_defs_mutable();
}

inline const uint8_t* resolve_mod_node_mgr() noexcept {
    if (__builtin_expect(g_pm.test_mode, 0)) {
        return g_pm.test_mod_node_mgr;
    }
    if (!g_pm.exe_base) {
        return nullptr;
    }
    return *reinterpret_cast<const uint8_t* const*>(g_pm.exe_base + kGlobalOffModNodeMgrPtr);
}

inline uint8_t* resolve_popgroup_pool() noexcept {
    if (__builtin_expect(g_pm.test_mode, 0)) {
        return g_pm.test_popgroup_pool;
    }
    if (!g_pm.exe_base) {
        return nullptr;
    }
    return *reinterpret_cast<uint8_t* const*>(g_pm.exe_base + kGlobalOffPopGroupPoolPtr);
}

inline const void* resolve_popgroup_null_sentinel() noexcept {
    if (__builtin_expect(g_pm.test_mode, 0)) {
        return g_pm.test_popgroup_null;
    }
    if (!g_pm.exe_base) {
        return nullptr;
    }
    return *reinterpret_cast<const void* const*>(g_pm.exe_base + kGlobalOffNullPopGroupPtr);
}

// ============================================================================
// 5. Simulation Snapshot Helper (Preserves 100% Bit-Exact m_Ids & m_Vals)
// ============================================================================

struct alignas(8) ModEntry16 {
    int64_t  val;
    int32_t  id;
    uint32_t pad;
};
static_assert(sizeof(ModEntry16) == 16u, "ModEntry16 must be 16 bytes");

struct ModSimSnapshot {
    static constexpr int32_t kInlineCap = 64;
    int32_t    ids_inline[kInlineCap];
    ModEntry16 vals_inline[kInlineCap];
    int32_t*   ids_heap  = nullptr;
    ModEntry16* vals_heap = nullptr;
    int32_t    ids_len   = 0;
    int32_t    vals_len  = 0;
    bool       valid     = false;

    ~ModSimSnapshot() {
        if (ids_heap) {
            std::free(ids_heap);
        }
        if (vals_heap) {
            std::free(vals_heap);
        }
    }

    int32_t*          ids_buf() noexcept       { return ids_heap ? ids_heap : ids_inline; }
    const int32_t*    ids_buf() const noexcept { return ids_heap ? ids_heap : ids_inline; }
    ModEntry16*       vals_buf() noexcept       { return vals_heap ? vals_heap : vals_inline; }
    const ModEntry16* vals_buf() const noexcept { return vals_heap ? vals_heap : vals_inline; }

    bool capture(const uint8_t* mod) noexcept {
        const int32_t n_ids  = *reinterpret_cast<const int32_t*>(mod + kModIdsSizeOff);
        const int32_t n_vals = *reinterpret_cast<const int32_t*>(mod + kModValsSizeOff);
        if (n_ids < 0 || n_vals < 0 || n_ids > 65536 || n_vals > 65536) {
            return false;
        }
        const int32_t*    src_ids  = *reinterpret_cast<const int32_t* const*>(mod + kModIdsDataOff);
        const ModEntry16* src_vals = *reinterpret_cast<const ModEntry16* const*>(mod + kModValsDataOff);
        if ((n_ids > 0 && !src_ids) || (n_vals > 0 && !src_vals)) {
            return false;
        }
        if (n_ids > kInlineCap) {
            ids_heap = static_cast<int32_t*>(std::malloc(static_cast<size_t>(n_ids) * sizeof(int32_t)));
            if (!ids_heap) {
                return false;
            }
        }
        if (n_vals > kInlineCap) {
            vals_heap = static_cast<ModEntry16*>(std::malloc(static_cast<size_t>(n_vals) * sizeof(ModEntry16)));
            if (!vals_heap) {
                return false;
            }
        }
        if (n_ids > 0) {
            std::memcpy(ids_buf(), src_ids, static_cast<size_t>(n_ids) * sizeof(int32_t));
        }
        if (n_vals > 0) {
            std::memcpy(vals_buf(), src_vals, static_cast<size_t>(n_vals) * sizeof(ModEntry16));
        }
        ids_len  = n_ids;
        vals_len = n_vals;
        valid    = true;
        return true;
    }

    bool equals(const uint8_t* mod) const noexcept {
        if (!valid) {
            return false;
        }
        const int32_t cur_ids  = *reinterpret_cast<const int32_t*>(mod + kModIdsSizeOff);
        const int32_t cur_vals = *reinterpret_cast<const int32_t*>(mod + kModValsSizeOff);
        if (cur_ids != ids_len || cur_vals != vals_len) {
            return false;
        }
        const int32_t*    dst_ids  = *reinterpret_cast<const int32_t* const*>(mod + kModIdsDataOff);
        const ModEntry16* dst_vals = *reinterpret_cast<const ModEntry16* const*>(mod + kModValsDataOff);
        if (ids_len > 0) {
            if (!dst_ids || std::memcmp(ids_buf(), dst_ids, static_cast<size_t>(ids_len) * sizeof(int32_t)) != 0) {
                return false;
            }
        }
        for (int32_t i = 0; i < vals_len; ++i) {
            if (!dst_vals || dst_vals[i].val != vals_buf()[i].val || dst_vals[i].id != vals_buf()[i].id) {
                return false;
            }
        }
        return true;
    }

    bool restore_if_changed(uint8_t* mod) const noexcept {
        if (!valid || equals(mod)) {
            return false;
        }
        const int32_t cap_ids  = *reinterpret_cast<const int32_t*>(mod + kModIdsCapOff);
        const int32_t cap_vals = *reinterpret_cast<const int32_t*>(mod + kModValsCapOff);
        if (cap_ids < ids_len || cap_vals < vals_len) {
            const int32_t req = (ids_len > vals_len) ? ids_len : vals_len;
            if (g_pm.exe_base != 0) {
                const auto fn_res = reinterpret_cast<ReserveModFn>(g_pm.exe_base + 0x00A82A84ULL);
                fn_res(mod, req, 0);
            } else {
                void* const* vtbl = *reinterpret_cast<void* const* const*>(mod);
                if (!vtbl || !vtbl[kModVfnReserve]) {
                    return false;
                }
                reinterpret_cast<ReserveModFn>(vtbl[kModVfnReserve])(mod, req, 0);
            }
        }
        if (*reinterpret_cast<const int32_t*>(mod + kModIdsCapOff) < ids_len ||
            *reinterpret_cast<const int32_t*>(mod + kModValsCapOff) < vals_len)
        {
            return false;
        }
        int32_t*    dst_ids  = *reinterpret_cast<int32_t* const*>(mod + kModIdsDataOff);
        ModEntry16* dst_vals = *reinterpret_cast<ModEntry16* const*>(mod + kModValsDataOff);
        if ((ids_len > 0 && !dst_ids) || (vals_len > 0 && !dst_vals)) {
            return false;
        }
        if (ids_len > 0) {
            std::memcpy(dst_ids, ids_buf(), static_cast<size_t>(ids_len) * sizeof(int32_t));
        }
        if (vals_len > 0) {
            std::memcpy(dst_vals, vals_buf(), static_cast<size_t>(vals_len) * sizeof(ModEntry16));
        }
        *reinterpret_cast<int32_t*>(mod + kModIdsSizeOff)  = ids_len;
        *reinterpret_cast<int32_t*>(mod + kModValsSizeOff) = vals_len;
        return true;
    }
};

// ============================================================================
// 6. CPopGroup Validation & Thread-Safe On-Demand Tooltip Materialization
// ============================================================================

inline bool validate_live_popgroup(const uint8_t* pg, uint32_t* out_slot_idx, uint32_t* out_handle) noexcept {
    if (!pg) {
        return false;
    }
    const uint8_t* const pool = resolve_popgroup_pool();
    if (!pool) {
        return false;
    }
    const void* const null_pg = resolve_popgroup_null_sentinel();
    if (pg == null_pg) {
        return false;
    }
    const uint16_t flags = *reinterpret_cast<const uint16_t*>(pg + kPopGroupFlagsOff);
    if ((flags & 1u) != 0u) {
        return false;
    }
    const uint32_t handle   = *reinterpret_cast<const uint32_t*>(pg + kPopGroupHandleOff);
    const uint32_t slot_idx = handle & 0x00FFFFFFu;
    const uint32_t capacity = *reinterpret_cast<const uint32_t*>(pool + kEntityPoolCapOff);
    const int32_t  max_id   = *reinterpret_cast<const int32_t*>(pool + kEntityPoolMaxIdOff);
    if (slot_idx >= capacity || slot_idx >= kMaxPopGroupSlots || static_cast<int32_t>(slot_idx) > max_id) {
        return false;
    }
    const uint8_t* const slots = *reinterpret_cast<const uint8_t* const*>(pool + kEntityPoolSlotsOff);
    if (!slots) {
        return false;
    }
    const uint8_t* const slot_ptr =
        *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(slot_idx) * 16u + 8u);
    if (slot_ptr != pg) {
        return false;
    }
    *out_slot_idx = slot_idx;
    *out_handle   = handle;
    return true;
}

inline uint8_t* resolve_popgroup_by_slot(uint32_t slot_idx, const void* expected_mod) noexcept {
    const uint8_t* const pool = resolve_popgroup_pool();
    if (!pool) {
        return nullptr;
    }
    const uint32_t capacity = *reinterpret_cast<const uint32_t*>(pool + kEntityPoolCapOff);
    const int32_t  max_id   = *reinterpret_cast<const int32_t*>(pool + kEntityPoolMaxIdOff);
    if (slot_idx >= capacity || slot_idx >= kMaxPopGroupSlots || static_cast<int32_t>(slot_idx) > max_id) {
        return nullptr;
    }
    const uint8_t* const slots = *reinterpret_cast<const uint8_t* const*>(pool + kEntityPoolSlotsOff);
    if (!slots) {
        return nullptr;
    }
    uint8_t* const pg = *reinterpret_cast<uint8_t* const*>(slots + static_cast<size_t>(slot_idx) * 16u + 8u);
    if (!pg || pg == resolve_popgroup_null_sentinel()) {
        return nullptr;
    }
    if (pg + kPopGroupModOff != static_cast<const uint8_t*>(expected_mod)) {
        return nullptr;
    }
    if ((*reinterpret_cast<const uint16_t*>(pg + kPopGroupFlagsOff) & 1u) != 0u) {
        return nullptr;
    }
    return pg;
}

inline void lock_node_mutex(uint8_t* node) noexcept {
    if (g_pm.fn_mutex_lock) {
        g_pm.fn_mutex_lock(node + kModNodeMutexOff);
    }
}

inline void unlock_node_mutex(uint8_t* node) noexcept {
    if (g_pm.fn_mutex_unlock) {
        g_pm.fn_mutex_unlock(node + kModNodeMutexOff);
    }
}

inline void invoke_mod_clear_virtual(uint8_t* mod, uint8_t* freelist) noexcept {
    if (g_pm.modops_active) {
        popmod::detour_mod_clear(mod, freelist);
        return;
    }
    if (g_pm.orig_mod_clear) {
        g_pm.orig_mod_clear(mod, freelist);
        return;
    }
    void* const* vtbl = *reinterpret_cast<void* const* const*>(mod);
    if (vtbl && vtbl[kModVfnClear]) {
        reinterpret_cast<ClearModFn>(vtbl[kModVfnClear])(mod, freelist);
    }
}

// Category-mask OR scanner (4-wide unrolled matching 0x000A97F8 & 0x000A9A28)
inline uint32_t scan_mod_cat_mask(const int32_t* ids, int32_t count, const uint8_t* defs) noexcept {
    if (count <= 0 || !ids || !defs) {
        return 0u;
    }
    uint32_t a0 = 0u, a1 = 0u, a2 = 0u, a3 = 0u;
    int32_t i = 0;
    for (; i + 4 <= count; i += 4) {
        a0 |= *reinterpret_cast<const uint32_t*>(defs + static_cast<int64_t>(ids[i + 0]) * kModDefStride + kModDefCatMaskOff);
        a1 |= *reinterpret_cast<const uint32_t*>(defs + static_cast<int64_t>(ids[i + 1]) * kModDefStride + kModDefCatMaskOff);
        a2 |= *reinterpret_cast<const uint32_t*>(defs + static_cast<int64_t>(ids[i + 2]) * kModDefStride + kModDefCatMaskOff);
        a3 |= *reinterpret_cast<const uint32_t*>(defs + static_cast<int64_t>(ids[i + 3]) * kModDefStride + kModDefCatMaskOff);
    }
    uint32_t acc = (a0 | a1) | (a2 | a3);
    for (; i < count; ++i) {
        acc |= *reinterpret_cast<const uint32_t*>(defs + static_cast<int64_t>(ids[i]) * kModDefStride + kModDefCatMaskOff);
    }
    return acc;
}

#if defined(__aarch64__)
// Extract exact earliest matching lane [0..3] from non-zero vceqq_u32 mask in 2 instructions
inline int32_t neon_first_match_lane(uint32x4_t mask) noexcept {
    const uint16x4_t narrowed = vshrn_n_u32(mask, 4);
    const uint64_t   bits     = vget_lane_u64(vreinterpret_u64_u16(narrowed), 0);
    return static_cast<int32_t>(__builtin_ctzll(bits) >> 4);
}
#endif

// Core fast single-entry adder shared by AddEntryUnscaled, AddEntryScaled, and AddModifier(notrack)
inline bool fast_try_add_entry_inplace(
    uint8_t* dst,
    int32_t mod_id,
    int64_t delta_val,
    uint8_t* def_entry,
    ThreadStatsSlot* st) noexcept
{
    const int32_t ids_size = *reinterpret_cast<const int32_t*>(dst + kModIdsSizeOff);
    int32_t* const ids = *reinterpret_cast<int32_t* const*>(dst + kModIdsDataOff);
    const int32_t hit_idx = (ids_size > 0 && ids) ? popmod::neon_find_id_4x2(ids, ids_size, mod_id) : -1;
    if (hit_idx >= 0) {
        ++st->add_entry_hits;
        uint8_t* const vals_base = *reinterpret_cast<uint8_t* const*>(dst + kModValsDataOff);
        int64_t* const slot_val = reinterpret_cast<int64_t*>(vals_base + static_cast<size_t>(hit_idx) * 16u);
        *slot_val = static_cast<int64_t>(static_cast<uint64_t>(*slot_val) + static_cast<uint64_t>(delta_val));
        return true;
    }

    const int32_t ids_cap   = *reinterpret_cast<const int32_t*>(dst + kModIdsCapOff);
    const int32_t vals_cap  = *reinterpret_cast<const int32_t*>(dst + kModValsCapOff);
    const int32_t vals_size = *reinterpret_cast<const int32_t*>(dst + kModValsSizeOff);
    uint8_t* const vals_base = *reinterpret_cast<uint8_t* const*>(dst + kModValsDataOff);

    if (ids_size >= 0 && ids_size < ids_cap && vals_size == ids_size && vals_size < vals_cap && ids && vals_base) {
        ++st->add_entry_inline_appends;
        ids[ids_size] = mod_id;
        *reinterpret_cast<int32_t*>(dst + kModIdsSizeOff) = ids_size + 1;

        auto* const slot = reinterpret_cast<ModEntry16*>(vals_base + static_cast<size_t>(vals_size) * 16u);
        slot->val = delta_val;
        slot->id  = mod_id;
        slot->pad = 0u;
        *reinterpret_cast<int32_t*>(dst + kModValsSizeOff) = vals_size + 1;

        // Read-before-write avoids multi-core dirty cacheline bouncing on g_pModifierDefs
        const uint32_t cur_flags = *reinterpret_cast<const uint32_t*>(def_entry + kModDefFlagsOff);
        if ((cur_flags & kModDefUsedFlag) == 0u) {
            *reinterpret_cast<uint32_t*>(def_entry + kModDefFlagsOff) = cur_flags | kModDefUsedFlag;
        }
        return true;
    }

    ++st->add_entry_growth_fallbacks;
    return false;
}

} // namespace

// ============================================================================
// 7. C-Linkage Materializer & File-Scope AAPCS64 X8-Preserving Naked Thunks
// ============================================================================

extern "C" __attribute__((visibility("hidden"), used))
void* g_mac_popmod_orig_tooltip[popmod::kNumTooltipReaderHooks] = {};

extern "C" __attribute__((visibility("hidden"), used))
void mts_mac_popmod_materialize_mod(const void* mod_ptr) noexcept {
    if (!g_pm.lazy_active || !mod_ptr || !g_elided_slots) {
        return;
    }
    ThreadStatsSlot* const st = get_thread_stats();
    if (st->in_materialize != 0u || st->in_shadow_verify != 0u) {
        return;
    }
    uint32_t slot_idx = 0u;
    if (!mod_map_lookup(reinterpret_cast<uintptr_t>(mod_ptr), &slot_idx)) {
        return;
    }
    const uint64_t cur_tag = g_elided_slots[slot_idx].load(std::memory_order_acquire);
    if (cur_tag == 0u) {
        return;
    }

    uint8_t* const pg = resolve_popgroup_by_slot(slot_idx, mod_ptr);
    if (!pg) {
        g_elided_slots[slot_idx].compare_exchange_strong(
            const_cast<uint64_t&>(cur_tag), 0u, std::memory_order_acq_rel, std::memory_order_relaxed);
        return;
    }
    const uint32_t cur_handle = *reinterpret_cast<const uint32_t*>(pg + kPopGroupHandleOff);
    if (encode_elided_tag(cur_handle, pg) != cur_tag) {
        return;
    }

    uint8_t* const node = pg + kPopGroupModNodeOff;
    uint8_t* const mod  = pg + kPopGroupModOff;

    lock_node_mutex(node);

    const uint64_t locked_tag = g_elided_slots[slot_idx].load(std::memory_order_acquire);
    if (locked_tag == 0u) {
        unlock_node_mutex(node);
        return;
    }
    if (resolve_popgroup_by_slot(slot_idx, mod_ptr) != pg ||
        encode_elided_tag(*reinterpret_cast<const uint32_t*>(pg + kPopGroupHandleOff), pg) != locked_tag)
    {
        g_elided_slots[slot_idx].store(0u, std::memory_order_release);
        unlock_node_mutex(node);
        return;
    }

    ModSimSnapshot snap;
    const bool have_snap = snap.capture(mod);

    g_elided_slots[slot_idx].store(0u, std::memory_order_release);

    const int32_t saved_track = *reinterpret_cast<const int32_t*>(mod + kModTrackDepthOff);
    if (saved_track < 1) {
        *reinterpret_cast<int32_t*>(mod + kModTrackDepthOff) = 1;
    }

    st->in_materialize = 1u;
    if (g_pm.orig_rebuild_popgroup) {
        g_pm.orig_rebuild_popgroup(pg, node);
    }
    st->in_materialize = 0u;

    if (saved_track >= 1) {
        *reinterpret_cast<int32_t*>(mod + kModTrackDepthOff) = saved_track;
    }

    if (have_snap && snap.restore_if_changed(mod)) {
        ++st->lazy_sim_restores;
    }
    ++st->lazy_tooltip_materializations;

    unlock_node_mutex(node);
}

#if defined(__aarch64__) && defined(__APPLE__)

extern "C" {
void mts_mac_popmod_tooltip_thunk_0();
void mts_mac_popmod_tooltip_thunk_1();
void mts_mac_popmod_tooltip_thunk_2();
void mts_mac_popmod_tooltip_thunk_3();
void mts_mac_popmod_tooltip_thunk_4();
void mts_mac_popmod_tooltip_thunk_5();
void mts_mac_popmod_tooltip_thunk_6();
void mts_mac_popmod_tooltip_thunk_7();
void mts_mac_popmod_tooltip_thunk_8();
void mts_mac_popmod_tooltip_thunk_9();
void mts_mac_popmod_tooltip_thunk_10();
void mts_mac_popmod_tooltip_thunk_11();
} // extern "C"

namespace {
void* const kTooltipThunkTable[popmod::kNumTooltipReaderHooks] = {
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_0),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_1),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_2),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_3),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_4),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_5),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_6),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_7),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_8),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_9),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_10),
    reinterpret_cast<void*>(&mts_mac_popmod_tooltip_thunk_11),
};
} // namespace

#else

namespace {
void* const kTooltipThunkTable[popmod::kNumTooltipReaderHooks] = {};
} // namespace

#endif

// ============================================================================
// 8. Pure 4x2 Unrolled ARM NEON Kernels & Detour Implementations
// ============================================================================

namespace popmod {

uint32_t fnv1a_u32_le(uint32_t x) noexcept {
    uint32_t h = (x & 0xFFu) ^ 0x811C9DC5u;
    h *= 0x01000193u;
    h ^= (x >> 8) & 0xFFu;
    h *= 0x01000193u;
    h ^= (x >> 16) & 0xFFu;
    h *= 0x01000193u;
    h ^= (x >> 24);
    h *= 0x01000193u;
    return h;
}

int64_t cfixed_mul_100000(int64_t a, int64_t b) noexcept {
    // Matches 0x000A95F4..0x000A9658 & 0x00079EA0..0x00079F10 bit-for-bit
    if (a >= -kFixedSafeMax && a <= kFixedSafeMax &&
        b >= -kFixedSafeMax && b <= kFixedSafeMax)
    {
        return (a * b) / kFixedScale;
    }
    const int64_t hi = (b > a) ? b : a;
    const int64_t lo = (a < b) ? a : b;
    const int64_t q  = hi / kFixedScale;
    const int64_t r  = hi - q * kFixedScale;
    const int64_t r_mul_lo = static_cast<int64_t>(
        static_cast<uint64_t>(r) * static_cast<uint64_t>(lo));
    const int64_t term2 = r_mul_lo / kFixedScale;
    return static_cast<int64_t>(
        static_cast<uint64_t>(q) * static_cast<uint64_t>(lo) +
        static_cast<uint64_t>(term2));
}

int64_t cfixed_clamp_0_100000_if(int64_t val, uint8_t def_flags_low_byte) noexcept {
    if ((def_flags_low_byte & kModDefClamp0To1Flag) == 0u) {
        return val;
    }
    if (val < 0) {
        return 0;
    }
    if (val > kFixedScale) {
        return kFixedScale;
    }
    return val;
}

int32_t neon_find_id_4x2(const int32_t* ids, int32_t count, int32_t target_id) noexcept {
    if (count <= 0 || !ids) {
        return -1;
    }
    int32_t i = 0;
#if defined(__aarch64__)
    const uint32x4_t vt = vdupq_n_u32(static_cast<uint32_t>(target_id));
    // 2x unrolled 128-bit NEON loop (8 x uint32_t IDs = 32 B per iteration across 4 NEON pipes)
    for (; i + 8 <= count; i += 8) {
        const auto* const p  = reinterpret_cast<const uint32_t*>(ids + i);
        const uint32x4_t  v0 = vld1q_u32(p);
        const uint32x4_t  v1 = vld1q_u32(p + 4);
        const uint32x4_t  m0 = vceqq_u32(v0, vt);
        const uint32x4_t  m1 = vceqq_u32(v1, vt);
        if (__builtin_expect(vmaxvq_u32(vorrq_u32(m0, m1)) != 0u, 0)) {
            if (vmaxvq_u32(m0) != 0u) {
                return i + neon_first_match_lane(m0);
            }
            return i + 4 + neon_first_match_lane(m1);
        }
    }
    if (i + 4 <= count) {
        const uint32x4_t v0 = vld1q_u32(reinterpret_cast<const uint32_t*>(ids + i));
        const uint32x4_t m0 = vceqq_u32(v0, vt);
        if (vmaxvq_u32(m0) != 0u) {
            return i + neon_first_match_lane(m0);
        }
        i += 4;
    }
#endif
    for (; i < count; ++i) {
        if (ids[i] == target_id) {
            return i;
        }
    }
    return -1;
}

void neon_find_dual_id_4x2(
    const int32_t* ids,
    int32_t count,
    int32_t id_a,
    int32_t id_b,
    int32_t* out_idx_a,
    int32_t* out_idx_b) noexcept
{
    int32_t idx_a = -1;
    int32_t idx_b = -1;
    if (count <= 0 || !ids) {
        *out_idx_a = -1;
        *out_idx_b = -1;
        return;
    }
    int32_t i = 0;
#if defined(__aarch64__)
    const uint32x4_t va = vdupq_n_u32(static_cast<uint32_t>(id_a));
    const uint32x4_t vb = vdupq_n_u32(static_cast<uint32_t>(id_b));
    for (; i + 8 <= count; i += 8) {
        const auto* const p   = reinterpret_cast<const uint32_t*>(ids + i);
        const uint32x4_t  v0  = vld1q_u32(p);
        const uint32x4_t  v1  = vld1q_u32(p + 4);
        const uint32x4_t  ma0 = vceqq_u32(v0, va);
        const uint32x4_t  ma1 = vceqq_u32(v1, va);
        const uint32x4_t  mb0 = vceqq_u32(v0, vb);
        const uint32x4_t  mb1 = vceqq_u32(v1, vb);
        const uint32x4_t  any = vorrq_u32(vorrq_u32(ma0, ma1), vorrq_u32(mb0, mb1));
        if (__builtin_expect(vmaxvq_u32(any) != 0u, 0)) {
            if (idx_a < 0 && vmaxvq_u32(vorrq_u32(ma0, ma1)) != 0u) {
                idx_a = (vmaxvq_u32(ma0) != 0u)
                            ? (i + neon_first_match_lane(ma0))
                            : (i + 4 + neon_first_match_lane(ma1));
            }
            if (idx_b < 0 && vmaxvq_u32(vorrq_u32(mb0, mb1)) != 0u) {
                idx_b = (vmaxvq_u32(mb0) != 0u)
                            ? (i + neon_first_match_lane(mb0))
                            : (i + 4 + neon_first_match_lane(mb1));
            }
            if (idx_a >= 0 && idx_b >= 0) {
                *out_idx_a = idx_a;
                *out_idx_b = idx_b;
                return;
            }
        }
    }
    if (i + 4 <= count && (idx_a < 0 || idx_b < 0)) {
        const uint32x4_t v0  = vld1q_u32(reinterpret_cast<const uint32_t*>(ids + i));
        const uint32x4_t ma0 = vceqq_u32(v0, va);
        const uint32x4_t mb0 = vceqq_u32(v0, vb);
        if (idx_a < 0 && vmaxvq_u32(ma0) != 0u) {
            idx_a = i + neon_first_match_lane(ma0);
        }
        if (idx_b < 0 && vmaxvq_u32(mb0) != 0u) {
            idx_b = i + neon_first_match_lane(mb0);
        }
        i += 4;
    }
#endif
    for (; i < count && (idx_a < 0 || idx_b < 0); ++i) {
        const int32_t cur = ids[i];
        if (idx_a < 0 && cur == id_a) {
            idx_a = i;
        }
        if (idx_b < 0 && cur == id_b) {
            idx_b = i;
        }
    }
    *out_idx_a = idx_a;
    *out_idx_b = idx_b;
}

int32_t ship_lookup_mult_mod_id(const void* ship_size_ptr, int32_t mod_id) noexcept {
    // Exact instruction match for 0x013446B4..0x01344780 (and standalone 0x01344804)
    if (!ship_size_ptr) {
        return kShipDefaultMultModId;
    }
    const auto* const ship = static_cast<const uint8_t*>(ship_size_ptr);
    const uint32_t mask    = *reinterpret_cast<const uint32_t*>(ship + kShipMultMaskOff);
    const uint8_t* buckets = *reinterpret_cast<const uint8_t* const*>(ship + kShipMultBucketsOff);
    const uint32_t max_psl = static_cast<uint32_t>(ship[kShipMultMaxPslOff]);
    if (!buckets) {
        return kShipDefaultMultModId;
    }

    const uint32_t h         = fnv1a_u32_le(static_cast<uint32_t>(mod_id));
    const int64_t  start_idx = static_cast<int64_t>(static_cast<int32_t>(mask & h));
    const int64_t  end_idx   = static_cast<int64_t>(static_cast<int32_t>(mask + max_psl + 1u));
    const uint8_t* const end_ptr = buckets + end_idx * static_cast<int64_t>(kShipMultBucketStride);
    const uint8_t* cur           = buckets + start_idx * static_cast<int64_t>(kShipMultBucketStride);

    if (cur[0] != 0u) {
        uint32_t psl = 1u;
        for (;;) {
            if (*reinterpret_cast<const int32_t*>(cur + 4u) == mod_id) {
                return (cur != end_ptr) ? *reinterpret_cast<const int32_t*>(cur + 8u)
                                        : kShipDefaultMultModId;
            }
            ++psl;
            cur += kShipMultBucketStride;
            if (static_cast<uint32_t>(cur[0]) < (psl & 0xFFu)) {
                break;
            }
        }
    }
    return kShipDefaultMultModId;
}

int64_t eval_ship_mod_dual_lookup_neon(
    const void* ship_size_ptr,
    const void* mod_ptr,
    int32_t mod_id,
    const uint8_t* mod_defs_base) noexcept
{
    const auto* const mod   = static_cast<const uint8_t*>(mod_ptr);
    const int32_t     count = *reinterpret_cast<const int32_t*>(mod + kModIdsSizeOff);
    if (count < 1) {
        return 0;
    }
    const int32_t* const ids       = *reinterpret_cast<const int32_t* const*>(mod + kModIdsDataOff);
    const uint8_t* const vals_base = *reinterpret_cast<const uint8_t* const*>(mod + kModValsDataOff);
    const int32_t        mult_id   = ship_lookup_mult_mod_id(ship_size_ptr, mod_id);

    int32_t flat_idx = -1;
    int32_t mult_idx = -1;
    neon_find_dual_id_4x2(ids, count, mod_id, mult_id, &flat_idx, &mult_idx);

    int64_t flat_v = 0;
    if (flat_idx >= 0) {
        const int64_t raw = *reinterpret_cast<const int64_t*>(vals_base + static_cast<size_t>(flat_idx) * 16u);
        const uint8_t flg = mod_defs_base[static_cast<int64_t>(mod_id) * static_cast<int64_t>(kModDefStride) +
                                          static_cast<int64_t>(kModDefFlagsOff)];
        flat_v = cfixed_clamp_0_100000_if(raw, flg);
    }

    int64_t mult_v = 0;
    if (mult_idx >= 0) {
        const int64_t raw = *reinterpret_cast<const int64_t*>(vals_base + static_cast<size_t>(mult_idx) * 16u);
        const uint8_t flg = mod_defs_base[static_cast<int64_t>(mult_id) * static_cast<int64_t>(kModDefStride) +
                                          static_cast<int64_t>(kModDefFlagsOff)];
        mult_v = cfixed_clamp_0_100000_if(raw, flg);
    }

    return static_cast<int64_t>(static_cast<uint64_t>(mult_v) + static_cast<uint64_t>(flat_v));
}

int64_t eval_mod_value_lookup_neon(
    const void* mod_ptr,
    int32_t mod_id,
    const uint8_t* mod_defs_base) noexcept
{
    const auto* const mod   = static_cast<const uint8_t*>(mod_ptr);
    const int32_t     count = *reinterpret_cast<const int32_t*>(mod + kModIdsSizeOff);
    if (count < 1) {
        return 0;
    }
    const int32_t* const ids = *reinterpret_cast<const int32_t* const*>(mod + kModIdsDataOff);
    const int32_t        idx = neon_find_id_4x2(ids, count, mod_id);
    if (idx < 0) {
        return 0;
    }
    const uint8_t* const vals_base = *reinterpret_cast<const uint8_t* const*>(mod + kModValsDataOff);
    const int64_t        raw       = *reinterpret_cast<const int64_t*>(vals_base + static_cast<size_t>(idx) * 16u);
    const uint8_t        flg       = mod_defs_base[static_cast<int64_t>(mod_id) * static_cast<int64_t>(kModDefStride) +
                                                   static_cast<int64_t>(kModDefFlagsOff)];
    return cfixed_clamp_0_100000_if(raw, flg);
}

// ----------------------------------------------------------------------------
// Hook Detours
// ----------------------------------------------------------------------------

int64_t detour_ship_mod_dual_lookup(const void* ship_size, const void* mod, int32_t mod_id) noexcept {
    if (!g_pm.lookup_active || !mod) {
        return g_pm.orig_ship_dual_lookup ? g_pm.orig_ship_dual_lookup(ship_size, mod, mod_id) : 0;
    }
    const uint8_t* const defs = resolve_mod_defs_const();
    if (!defs) {
        return g_pm.orig_ship_dual_lookup ? g_pm.orig_ship_dual_lookup(ship_size, mod, mod_id) : 0;
    }

    ThreadStatsSlot* const st = get_thread_stats();
    ++st->dual_lookup_calls;

    const int64_t fast_res = eval_ship_mod_dual_lookup_neon(ship_size, mod, mod_id, defs);
    if (__builtin_expect(g_pm.verify_enabled, 0) && g_pm.orig_ship_dual_lookup && st->in_shadow_verify == 0u) {
        st->in_shadow_verify = 1u;
        const int64_t ref_res = g_pm.orig_ship_dual_lookup(ship_size, mod, mod_id);
        st->in_shadow_verify = 0u;
        ++st->verify_checks;
        if (fast_res != ref_res) {
            ++st->verify_mismatches;
            return ref_res;
        }
    }
    return fast_res;
}

int64_t detour_mod_value_lookup(const void* mod, int32_t mod_id) noexcept {
    if (!g_pm.lookup_active || !mod) {
        return g_pm.orig_mod_value_lookup ? g_pm.orig_mod_value_lookup(mod, mod_id) : 0;
    }
    const uint8_t* const defs = resolve_mod_defs_const();
    if (!defs) {
        return g_pm.orig_mod_value_lookup ? g_pm.orig_mod_value_lookup(mod, mod_id) : 0;
    }

    ThreadStatsSlot* const st = get_thread_stats();
    ++st->single_lookup_calls;

    const int64_t fast_res = eval_mod_value_lookup_neon(mod, mod_id, defs);
    if (__builtin_expect(g_pm.verify_enabled, 0) && g_pm.orig_mod_value_lookup && st->in_shadow_verify == 0u) {
        st->in_shadow_verify = 1u;
        const int64_t ref_res = g_pm.orig_mod_value_lookup(mod, mod_id);
        st->in_shadow_verify = 0u;
        ++st->verify_checks;
        if (fast_res != ref_res) {
            ++st->verify_mismatches;
            return ref_res;
        }
    }
    return fast_res;
}

void detour_add_entry_unscaled(void* dst_mod, const void* entry16) noexcept {
    ThreadStatsSlot* const st = get_thread_stats();
    if (!g_pm.modops_active || !dst_mod || !entry16 || st->in_shadow_verify != 0u) {
        if (g_pm.orig_add_entry_unscaled) {
            g_pm.orig_add_entry_unscaled(dst_mod, entry16);
        }
        return;
    }
    uint8_t* const defs = resolve_mod_defs_mutable();
    if (!defs) {
        if (g_pm.orig_add_entry_unscaled) {
            g_pm.orig_add_entry_unscaled(dst_mod, entry16);
        }
        return;
    }

    ++st->add_entry_unscaled_calls;
    auto* const       dst   = static_cast<uint8_t*>(dst_mod);
    const auto* const entry = static_cast<const ModEntry16*>(entry16);
    const int32_t     mod_id = entry->id;
    uint8_t* const    def   = defs + static_cast<int64_t>(mod_id) * static_cast<int64_t>(kModDefStride);

    const uint32_t def_cat = *reinterpret_cast<const uint32_t*>(def + kModDefCatMaskOff);
    const uint32_t dst_cat = *reinterpret_cast<const uint32_t*>(dst + kModCategoryMaskOff);
    if ((dst_cat & def_cat) == 0u) {
        return;
    }

    if (__builtin_expect(g_pm.verify_enabled, 0) && g_pm.orig_add_entry_unscaled) {
        const int32_t pre_n = *reinterpret_cast<const int32_t*>(dst + kModIdsSizeOff);
        if (pre_n >= 0 && pre_n < *reinterpret_cast<const int32_t*>(dst + kModIdsCapOff) &&
            pre_n < *reinterpret_cast<const int32_t*>(dst + kModValsCapOff) && pre_n <= 64)
        {
            ModSimSnapshot pre_snap, fast_snap;
            if (pre_snap.capture(dst)) {
                (void)fast_try_add_entry_inplace(dst, mod_id, entry->val, def, st);
                if (fast_snap.capture(dst)) {
                    (void)pre_snap.restore_if_changed(dst);
                    st->in_shadow_verify = 1u;
                    g_pm.orig_add_entry_unscaled(dst_mod, entry16);
                    st->in_shadow_verify = 0u;
                    ++st->verify_checks;
                    if (!fast_snap.equals(dst)) {
                        ++st->verify_mismatches;
                    }
                    return;
                }
            }
        }
    }

    if (!fast_try_add_entry_inplace(dst, mod_id, entry->val, def, st)) {
        if (g_pm.orig_add_entry_unscaled) {
            g_pm.orig_add_entry_unscaled(dst_mod, entry16);
        }
    }
}

void detour_add_entry_scaled(void* dst_mod, const void* entry16, int64_t scale) noexcept {
    ThreadStatsSlot* const st = get_thread_stats();
    if (!g_pm.modops_active || !dst_mod || !entry16 || st->in_shadow_verify != 0u) {
        if (g_pm.orig_add_entry_scaled) {
            g_pm.orig_add_entry_scaled(dst_mod, entry16, scale);
        }
        return;
    }
    uint8_t* const defs = resolve_mod_defs_mutable();
    if (!defs) {
        if (g_pm.orig_add_entry_scaled) {
            g_pm.orig_add_entry_scaled(dst_mod, entry16, scale);
        }
        return;
    }

    ++st->add_entry_scaled_calls;
    auto* const       dst    = static_cast<uint8_t*>(dst_mod);
    const auto* const entry  = static_cast<const ModEntry16*>(entry16);
    const int32_t     mod_id = entry->id;
    uint8_t* const    def    = defs + static_cast<int64_t>(mod_id) * static_cast<int64_t>(kModDefStride);

    const uint32_t def_cat = *reinterpret_cast<const uint32_t*>(def + kModDefCatMaskOff);
    const uint32_t dst_cat = *reinterpret_cast<const uint32_t*>(dst + kModCategoryMaskOff);
    if ((dst_cat & def_cat) == 0u) {
        return;
    }

    const int64_t scaled_val = cfixed_mul_100000(entry->val, scale);

    if (__builtin_expect(g_pm.verify_enabled, 0) && g_pm.orig_add_entry_scaled) {
        const int32_t pre_n = *reinterpret_cast<const int32_t*>(dst + kModIdsSizeOff);
        if (pre_n >= 0 && pre_n < *reinterpret_cast<const int32_t*>(dst + kModIdsCapOff) &&
            pre_n < *reinterpret_cast<const int32_t*>(dst + kModValsCapOff) && pre_n <= 64)
        {
            ModSimSnapshot pre_snap, fast_snap;
            if (pre_snap.capture(dst)) {
                (void)fast_try_add_entry_inplace(dst, mod_id, scaled_val, def, st);
                if (fast_snap.capture(dst)) {
                    (void)pre_snap.restore_if_changed(dst);
                    st->in_shadow_verify = 1u;
                    g_pm.orig_add_entry_scaled(dst_mod, entry16, scale);
                    st->in_shadow_verify = 0u;
                    ++st->verify_checks;
                    if (!fast_snap.equals(dst)) {
                        ++st->verify_mismatches;
                    }
                    return;
                }
            }
        }
    }

    if (!fast_try_add_entry_inplace(dst, mod_id, scaled_val, def, st)) {
        if (g_pm.orig_add_entry_scaled) {
            g_pm.orig_add_entry_scaled(dst_mod, entry16, scale);
        }
    }
}

void detour_add_modifier(
    void* dst_mod,
    const void* src_mod,
    void* freelist,
    int64_t scale,
    uint32_t inc_mask,
    uint32_t exc_mask,
    const void* label_override) noexcept
{
    if (!dst_mod || !src_mod) {
        if (g_pm.orig_add_modifier) {
            g_pm.orig_add_modifier(dst_mod, src_mod, freelist, scale, inc_mask, exc_mask, label_override);
        }
        return;
    }

    auto* const       dst = static_cast<uint8_t*>(dst_mod);
    const auto* const src = static_cast<const uint8_t*>(src_mod);

    // Safety invariant: if a non-lazy parent CModifier (m_nTrackDepth >= 1) ever imports
    // an elided CPopGroup CModifier as src, materialize src's m_Children first.
    const int32_t track_depth = *reinterpret_cast<const int32_t*>(dst + kModTrackDepthOff);
    if (track_depth >= 1 && g_pm.lazy_active) {
        mts_mac_popmod_materialize_mod(src_mod);
    }

    ThreadStatsSlot* const st = get_thread_stats();
    if (!g_pm.modops_active || st->in_shadow_verify != 0u) {
        if (g_pm.orig_add_modifier) {
            g_pm.orig_add_modifier(dst_mod, src_mod, freelist, scale, inc_mask, exc_mask, label_override);
        }
        return;
    }

    ++st->add_mod_calls;

    // Devirtualized IsEmpty() check (vfn[9] at +0x48, polymorphic fallback for generators)
    void* const* const src_vtbl = *reinterpret_cast<void* const* const*>(src);
    if (src_vtbl && src_vtbl[kModVfnIsEmpty]) {
        if (g_pm.fn_base_is_empty && src_vtbl[kModVfnIsEmpty] == g_pm.fn_base_is_empty) {
            if (*reinterpret_cast<const int32_t*>(src + kModValsSizeOff) == 0) {
                return;
            }
        } else {
            if ((reinterpret_cast<IsEmptyModFn>(src_vtbl[kModVfnIsEmpty])(src_mod) & 1u) != 0u) {
                return;
            }
        }
    }

    const int32_t src_n = *reinterpret_cast<const int32_t*>(src + kModValsSizeOff);
    if (src_n <= 0) {
        return;
    }

    const uint32_t eff_inc = (*reinterpret_cast<const uint32_t*>(dst + kModCategoryMaskOff)) & inc_mask;
    if (eff_inc == 0u) {
        return;
    }

    // When m_nTrackDepth < 1 (100% of lazy CPopGroup rebuilds), skip m_Children completely
    // and execute the entire entry-merge loop inline with 4x2 NEON ID lookups.
    if (track_depth < 1) {
        uint8_t* const defs = resolve_mod_defs_mutable();
        if (!defs) {
            if (g_pm.orig_add_modifier) {
                g_pm.orig_add_modifier(dst_mod, src_mod, freelist, scale, inc_mask, exc_mask, label_override);
            }
            return;
        }
        const auto* const src_vals = *reinterpret_cast<const ModEntry16* const*>(src + kModValsDataOff);
        if (!src_vals) {
            return;
        }
        ++st->add_mod_fast_notrack;
        const bool is_unscaled = (scale == kFixedScale);
        for (int32_t k = 0; k < src_n; ++k) {
            const ModEntry16& e      = src_vals[k];
            const int32_t     mod_id = e.id;
            uint8_t* const    def    = defs + static_cast<int64_t>(mod_id) * static_cast<int64_t>(kModDefStride);
            const uint32_t    cat    = *reinterpret_cast<const uint32_t*>(def + kModDefCatMaskOff);
            if ((cat & eff_inc) == 0u || (cat & exc_mask) != 0u) {
                continue;
            }
            const int64_t delta = is_unscaled ? e.val : cfixed_mul_100000(e.val, scale);
            if (!fast_try_add_entry_inplace(dst, mod_id, delta, def, st)) {
                if (is_unscaled) {
                    if (g_pm.orig_add_entry_unscaled) {
                        g_pm.orig_add_entry_unscaled(dst_mod, &e);
                    }
                } else {
                    if (g_pm.orig_add_entry_scaled) {
                        g_pm.orig_add_entry_scaled(dst_mod, &e, scale);
                    }
                }
            }
        }
        return;
    }

    // m_nTrackDepth >= 1: delegate to orig_add_modifier (which still uses our NEON
    // AddEntryUnscaled / AddEntryScaled / CopyScaled detours while preserving exact
    // exception-safe CRefString & m_Children cloning).
    if (g_pm.orig_add_modifier) {
        g_pm.orig_add_modifier(dst_mod, src_mod, freelist, scale, inc_mask, exc_mask, label_override);
    }
}

void detour_copy_scaled(
    void* dst_mod,
    const void* src_mod,
    int64_t scale,
    uint32_t inc_mask,
    uint32_t exc_mask) noexcept
{
    ThreadStatsSlot* const st = get_thread_stats();
    if (!g_pm.modops_active || !dst_mod || !src_mod || dst_mod == src_mod || st->in_shadow_verify != 0u) {
        if (g_pm.orig_copy_scaled) {
            g_pm.orig_copy_scaled(dst_mod, src_mod, scale, inc_mask, exc_mask);
        }
        return;
    }
    const uint8_t* const defs = resolve_mod_defs_const();
    if (!defs) {
        if (g_pm.orig_copy_scaled) {
            g_pm.orig_copy_scaled(dst_mod, src_mod, scale, inc_mask, exc_mask);
        }
        return;
    }

    auto* const       dst       = static_cast<uint8_t*>(dst_mod);
    const auto* const src       = static_cast<const uint8_t*>(src_mod);
    const int32_t     src_ids_n = *reinterpret_cast<const int32_t*>(src + kModIdsSizeOff);
    const int32_t     src_n     = *reinterpret_cast<const int32_t*>(src + kModValsSizeOff);
    if (src_n < 0 || src_ids_n < 0 || src_ids_n != src_n) {
        if (g_pm.orig_copy_scaled) {
            g_pm.orig_copy_scaled(dst_mod, src_mod, scale, inc_mask, exc_mask);
        }
        return;
    }

    // Ensure dst buffers have capacity >= src_n before copying metadata/arrays.
    // IMPORTANT: Base CPdxModifier vtable (0x032b1908) has only 14 slots (vtbl[0..13]);
    // vtbl[15] (Reserve) only exists on derived CModifier vtables! In live Stellaris
    // (g_pm.exe_base != 0), delegate cold capacity-growth directly to orig_copy_scaled.
    if (*reinterpret_cast<const int32_t*>(dst + kModIdsCapOff) < src_n ||
        *reinterpret_cast<const int32_t*>(dst + kModValsCapOff) < src_n)
    {
        if (g_pm.exe_base != 0) {
            if (g_pm.orig_copy_scaled) {
                g_pm.orig_copy_scaled(dst_mod, src_mod, scale, inc_mask, exc_mask);
            }
            return;
        }
        void* const* const dst_vtbl = *reinterpret_cast<void* const* const*>(dst);
        if (!dst_vtbl || !dst_vtbl[kModVfnReserve]) {
            if (g_pm.orig_copy_scaled) {
                g_pm.orig_copy_scaled(dst_mod, src_mod, scale, inc_mask, exc_mask);
            }
            return;
        }
        *reinterpret_cast<int32_t*>(dst + kModIdsSizeOff)  = 0;
        *reinterpret_cast<int32_t*>(dst + kModValsSizeOff) = 0;
        reinterpret_cast<ReserveModFn>(dst_vtbl[kModVfnReserve])(dst_mod, src_n, 0);
        if (*reinterpret_cast<const int32_t*>(dst + kModIdsCapOff) < src_n ||
            *reinterpret_cast<const int32_t*>(dst + kModValsCapOff) < src_n)
        {
            if (g_pm.orig_copy_scaled) {
                g_pm.orig_copy_scaled(dst_mod, src_mod, scale, inc_mask, exc_mask);
            }
            return;
        }
    }

    ++st->copy_scaled_calls;

    // 1. Metadata copy matching 0x00079C90..0x00079CD8
    dst[kModActiveFlagOff] = src[kModActiveFlagOff];
    *reinterpret_cast<int32_t*>(dst + kModTrackDepthOff) =
        *reinterpret_cast<const int32_t*>(src + kModTrackDepthOff);

    void* const src_name = *reinterpret_cast<void* const*>(src + kModNamePtrOff);
    void* const dst_name = *reinterpret_cast<void* const*>(dst + kModNamePtrOff);
    if (src_name != dst_name && src_name && dst_name) {
        void* const* const s_vtbl = *reinterpret_cast<void* const* const*>(src_name);
        void* const        added  = reinterpret_cast<RefStrAddRefFn>(s_vtbl[1])(src_name);
        void* const* const d_vtbl = *reinterpret_cast<void* const* const*>(dst_name);
        reinterpret_cast<RefStrReleaseFn>(d_vtbl[0])(dst_name);
        *reinterpret_cast<void**>(dst + kModNamePtrOff) = added;
    }
    *reinterpret_cast<uint32_t*>(dst + kModCategoryMaskOff) =
        *reinterpret_cast<const uint32_t*>(src + kModCategoryMaskOff);

    if (src_n == 0) {
        *reinterpret_cast<int32_t*>(dst + kModIdsSizeOff)  = 0;
        *reinterpret_cast<int32_t*>(dst + kModValsSizeOff) = 0;
        return;
    }

    const auto* const src_vals = *reinterpret_cast<const ModEntry16* const*>(src + kModValsDataOff);
    int32_t* const    dst_ids  = *reinterpret_cast<int32_t* const*>(dst + kModIdsDataOff);
    auto* const       dst_vals = *reinterpret_cast<ModEntry16* const*>(dst + kModValsDataOff);

    // 2. Fast NEON 64B bulk-copy + deinterleave path when unscaled & all entries pass mask
    if (scale == kFixedScale && exc_mask == 0u) {
        bool all_pass = true;
        for (int32_t k = 0; k < src_n; ++k) {
            const uint32_t cat = *reinterpret_cast<const uint32_t*>(
                defs + static_cast<int64_t>(src_vals[k].id) * static_cast<int64_t>(kModDefStride) +
                static_cast<int64_t>(kModDefCatMaskOff));
            if ((cat & inc_mask) == 0u) {
                all_pass = false;
                break;
            }
        }
        if (all_pass) {
            ++st->copy_scaled_neon_bulk;
            int32_t k = 0;
#if defined(__aarch64__)
            for (; k + 4 <= src_n; k += 4) {
                const auto* const sv = reinterpret_cast<const uint8_t*>(src_vals + k);
                auto* const       dv = reinterpret_cast<uint8_t*>(dst_vals + k);
                const uint8x16_t e0 = vld1q_u8(sv + 0u);
                const uint8x16_t e1 = vld1q_u8(sv + 16u);
                const uint8x16_t e2 = vld1q_u8(sv + 32u);
                const uint8x16_t e3 = vld1q_u8(sv + 48u);
                vst1q_u8(dv + 0u,  e0);
                vst1q_u8(dv + 16u, e1);
                vst1q_u8(dv + 32u, e2);
                vst1q_u8(dv + 48u, e3);

                // Extract [id0, id1, id2, id3] directly from {val, id, pad} 128-bit entries
                const int64x2_t hi01 = vuzp2q_s64(vreinterpretq_s64_u8(e0), vreinterpretq_s64_u8(e1));
                const int64x2_t hi23 = vuzp2q_s64(vreinterpretq_s64_u8(e2), vreinterpretq_s64_u8(e3));
                const int32x4_t ids4 = vuzp1q_s32(vreinterpretq_s32_s64(hi01), vreinterpretq_s32_s64(hi23));
                vst1q_s32(dst_ids + k, ids4);
            }
#endif
            for (; k < src_n; ++k) {
                dst_vals[k] = src_vals[k];
                dst_ids[k]  = src_vals[k].id;
            }
            *reinterpret_cast<int32_t*>(dst + kModIdsSizeOff)  = src_n;
            *reinterpret_cast<int32_t*>(dst + kModValsSizeOff) = src_n;
            if (__builtin_expect(g_pm.verify_enabled, 0) && g_pm.orig_copy_scaled) {
                ModSimSnapshot fast_snap;
                if (fast_snap.capture(dst)) {
                    st->in_shadow_verify = 1u;
                    g_pm.orig_copy_scaled(dst_mod, src_mod, scale, inc_mask, exc_mask);
                    st->in_shadow_verify = 0u;
                    ++st->verify_checks;
                    if (!fast_snap.equals(dst)) {
                        ++st->verify_mismatches;
                    }
                }
            }
            return;
        }
    }

    // 3. Direct in-register filtered / scaled write (eliminates per-element 0x0007A204 calls)
    const bool is_unscaled = (scale == kFixedScale);
    int32_t out = 0;
    for (int32_t k = 0; k < src_n; ++k) {
        const ModEntry16 e   = src_vals[k];
        const uint32_t   cat = *reinterpret_cast<const uint32_t*>(
            defs + static_cast<int64_t>(e.id) * static_cast<int64_t>(kModDefStride) +
            static_cast<int64_t>(kModDefCatMaskOff));
        if ((cat & inc_mask) == 0u || (cat & exc_mask) != 0u) {
            continue;
        }
        dst_ids[out]      = e.id;
        dst_vals[out].val = is_unscaled ? e.val : cfixed_mul_100000(e.val, scale);
        dst_vals[out].id  = e.id;
        dst_vals[out].pad = e.pad;
        ++out;
    }
    *reinterpret_cast<int32_t*>(dst + kModIdsSizeOff)  = out;
    *reinterpret_cast<int32_t*>(dst + kModValsSizeOff) = out;

    if (__builtin_expect(g_pm.verify_enabled, 0) && g_pm.orig_copy_scaled) {
        ModSimSnapshot fast_snap;
        if (fast_snap.capture(dst)) {
            st->in_shadow_verify = 1u;
            g_pm.orig_copy_scaled(dst_mod, src_mod, scale, inc_mask, exc_mask);
            st->in_shadow_verify = 0u;
            ++st->verify_checks;
            if (!fast_snap.equals(dst)) {
                ++st->verify_mismatches;
            }
        }
    }
}

void detour_mod_clear(void* mod_ptr, void* freelist_ptr) noexcept {
    if (!g_pm.modops_active || !mod_ptr) {
        if (g_pm.orig_mod_clear) {
            g_pm.orig_mod_clear(mod_ptr, freelist_ptr);
        }
        return;
    }

    ThreadStatsSlot* const st = get_thread_stats();
    ++st->clear_calls;

    auto* const   mod     = static_cast<uint8_t*>(mod_ptr);
    const int32_t n_child = *reinterpret_cast<const int32_t*>(mod + kModChildrenSizeOff);
    if (n_child > 0) {
        uint8_t* const    children  = *reinterpret_cast<uint8_t* const*>(mod + kModChildrenDataOff);
        auto* const       fl        = static_cast<uint8_t*>(freelist_ptr);
        const void* const empty_str = g_pm.empty_ref_string;

        // Fused single-pass release of child.mod (+0x00) and child.label (+0x10)
        for (int32_t i = 0; i < n_child; ++i) {
            uint8_t* const entry     = children + static_cast<size_t>(i) * 32u;
            auto* const    child_mod = *reinterpret_cast<uint8_t* const*>(entry + 0x00u);
            if (child_mod) {
                void* const* const vtbl   = *reinterpret_cast<void* const* const*>(child_mod);
                void* const        rel_fn = vtbl ? vtbl[kModVfnRelease] : nullptr;
                if (g_pm.fn_noop_release && rel_fn == g_pm.fn_noop_release) {
                    ++st->clear_devirt_noops;
                } else if (g_pm.fn_pooled_release && rel_fn == g_pm.fn_pooled_release && fl) {
                    ++st->clear_devirt_pooled;
                    auto* const rc = reinterpret_cast<std::atomic<int32_t>*>(child_mod + kPooledModRefCountOff);
                    if (rc->fetch_sub(1, std::memory_order_acq_rel) == 1) {
                        *reinterpret_cast<void**>(child_mod + kPooledModNextOff) = nullptr;
                        void* const head = *reinterpret_cast<void* const*>(fl + 0x00u);
                        void* const tail = *reinterpret_cast<void* const*>(fl + 0x08u);
                        if (!head) {
                            *reinterpret_cast<void**>(fl + 0x00u) = child_mod;
                        } else {
                            *reinterpret_cast<void**>(static_cast<uint8_t*>(tail) + kPooledModNextOff) = child_mod;
                        }
                        *reinterpret_cast<void**>(fl + 0x08u) = child_mod;
                        detour_mod_clear(child_mod, fl);
                    }
                } else if (rel_fn) {
                    reinterpret_cast<ReleaseModFn>(rel_fn)(child_mod, fl);
                }
            }

            void* const label = *reinterpret_cast<void* const*>(entry + 0x10u);
            if (label && label != empty_str) {
                void* const* const l_vtbl = *reinterpret_cast<void* const* const*>(label);
                if (l_vtbl && l_vtbl[0]) {
                    reinterpret_cast<RefStrReleaseFn>(l_vtbl[0])(label);
                }
            }
        }
    }

    *reinterpret_cast<int32_t*>(mod + kModChildrenSizeOff) = 0;
    *reinterpret_cast<int32_t*>(mod + kModIdsSizeOff)      = 0;
    *reinterpret_cast<int32_t*>(mod + kModValsSizeOff)     = 0;
}

void detour_add_child_node(void* dst_node_ptr, void* src_node_ptr, int64_t scale, uint32_t inc_mask) noexcept {
    if (!g_pm.modops_active || !dst_node_ptr || !src_node_ptr ||
        !g_pm.fn_ensure_updated || !g_pm.fn_mark_dirty || !g_pm.fn_register_child_link)
    {
        if (g_pm.orig_add_child_node) {
            g_pm.orig_add_child_node(dst_node_ptr, src_node_ptr, scale, inc_mask);
        }
        return;
    }
    const uint8_t* const mgr = resolve_mod_node_mgr();
    if (!mgr) {
        if (g_pm.orig_add_child_node) {
            g_pm.orig_add_child_node(dst_node_ptr, src_node_ptr, scale, inc_mask);
        }
        return;
    }

    g_pm.fn_ensure_updated(src_node_ptr);

    auto* const       dst = static_cast<uint8_t*>(dst_node_ptr);
    const auto* const src = static_cast<const uint8_t*>(src_node_ptr);

    const uint8_t track_dirty = mgr[kModMgrTrackDirtyOff];
    const bool    dst_is_leaf =
        (*reinterpret_cast<const volatile uint32_t*>(dst + kModNodeChildCountOff) == 0u) &&
        (*reinterpret_cast<const volatile uint32_t*>(dst + kModNodeChildSpinLockOff) == 0u);

    const uint8_t* defs = nullptr;
    if (track_dirty != 0u && (!dst_is_leaf || g_pm.verify_enabled)) {
        defs = resolve_mod_defs_const();
        if (!defs) {
            if (g_pm.orig_add_child_node) {
                g_pm.orig_add_child_node(dst_node_ptr, src_node_ptr, scale, inc_mask);
            }
            return;
        }
    }

    ThreadStatsSlot* const st = get_thread_stats();
    ++st->add_child_node_calls;

    uint32_t src_or_cat = 0u;
    if (track_dirty != 0u) {
        if (dst_is_leaf) {
            ++st->add_child_leaf_skips;
            if (__builtin_expect(g_pm.verify_enabled, 0)) {
                ++st->verify_checks;
                if (*reinterpret_cast<const volatile uint32_t*>(dst + kModNodeChildCountOff) != 0u) {
                    ++st->verify_mismatches;
                }
            }
        } else {
            const int32_t* const ids   = *reinterpret_cast<const int32_t* const*>(src + kModNodeIdsDataOff);
            const int32_t        count = *reinterpret_cast<const int32_t*>(src + kModNodeIdsSizeOff);
            src_or_cat = scan_mod_cat_mask(ids, count, defs);
        }
    }

    detour_add_modifier(
        dst + kModNodeModOff,
        src + kModNodeModOff,
        dst + kModNodeFreelistOff,
        scale,
        inc_mask,
        0u,
        nullptr);

    if (track_dirty != 0u && !dst_is_leaf) {
        const uint32_t dst_cat   = *reinterpret_cast<const uint32_t*>(dst + kModNodeCatMaskOff);
        const uint32_t mark_mask = src_or_cat & dst_cat & inc_mask;
        if (mark_mask != 0u) {
            g_pm.fn_mark_dirty(dst_node_ptr, mark_mask);
        }
    }

    g_pm.fn_register_child_link(dst_node_ptr, src_node_ptr);
}

void detour_add_scaled_child_entry(
    void* dst_node_ptr,
    const void* child_entry_ptr,
    int64_t parent_scale,
    uint32_t inc_mask) noexcept
{
    if (!g_pm.modops_active || !dst_node_ptr || !child_entry_ptr || !g_pm.fn_mark_dirty) {
        if (g_pm.orig_add_scaled_child) {
            g_pm.orig_add_scaled_child(dst_node_ptr, child_entry_ptr, parent_scale, inc_mask);
        }
        return;
    }
    const uint8_t* const mgr = resolve_mod_node_mgr();
    if (!mgr) {
        if (g_pm.orig_add_scaled_child) {
            g_pm.orig_add_scaled_child(dst_node_ptr, child_entry_ptr, parent_scale, inc_mask);
        }
        return;
    }

    auto* const       dst   = static_cast<uint8_t*>(dst_node_ptr);
    const auto* const entry = static_cast<const uint8_t*>(child_entry_ptr);
    const auto* const cmod  = *reinterpret_cast<const uint8_t* const*>(entry + 0x00u);
    if (!cmod) {
        return;
    }

    const uint8_t  track_dirty = mgr[kModMgrTrackDirtyOff];
    const uint32_t entry_mask  = *reinterpret_cast<const uint32_t*>(entry + 0x18u);
    const bool     dst_is_leaf =
        (*reinterpret_cast<const volatile uint32_t*>(dst + kModNodeChildCountOff) == 0u) &&
        (*reinterpret_cast<const volatile uint32_t*>(dst + kModNodeChildSpinLockOff) == 0u);

    const uint8_t* defs = nullptr;
    if (track_dirty != 0u && !dst_is_leaf) {
        defs = resolve_mod_defs_const();
        if (!defs) {
            if (g_pm.orig_add_scaled_child) {
                g_pm.orig_add_scaled_child(dst_node_ptr, child_entry_ptr, parent_scale, inc_mask);
            }
            return;
        }
    }

    ThreadStatsSlot* const st = get_thread_stats();
    ++st->add_scaled_child_calls;

    uint32_t dirty_cat = 0xFFFFFFFFu;
    if (track_dirty != 0u) {
        if (dst_is_leaf) {
            ++st->add_scaled_leaf_skips;
            dirty_cat = 0u;
        } else {
            const int32_t* const ids   = *reinterpret_cast<const int32_t* const*>(cmod + kModIdsDataOff);
            const int32_t        count = *reinterpret_cast<const int32_t*>(cmod + kModIdsSizeOff);
            dirty_cat = scan_mod_cat_mask(ids, count, defs) & entry_mask;
        }
    }

    const int64_t     child_scale    = *reinterpret_cast<const int64_t*>(entry + 0x08u);
    const int64_t     combined_scale = cfixed_mul_100000(child_scale, parent_scale);
    const uint32_t    eff_inc        = entry_mask & inc_mask;
    const void* const label_ptr      = (entry[0x1Cu] != 0u) ? (entry + 0x10u) : nullptr;

    detour_add_modifier(
        dst + kModNodeModOff,
        cmod,
        dst + kModNodeFreelistOff,
        combined_scale,
        eff_inc,
        0u,
        label_ptr);

    if (track_dirty != 0u && !dst_is_leaf) {
        const uint32_t dst_cat   = *reinterpret_cast<const uint32_t*>(dst + kModNodeCatMaskOff);
        const uint32_t mark_mask = dirty_cat & dst_cat & inc_mask;
        if (mark_mask != 0u) {
            g_pm.fn_mark_dirty(dst_node_ptr, mark_mask);
        }
    }
}

void detour_rebuild_popgroup_mod(void* pg_ptr, void* node_ptr) noexcept {
    if (!g_pm.lazy_active || !g_elided_slots) {
        if (g_pm.orig_rebuild_popgroup) {
            g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
        }
        return;
    }

    ThreadStatsSlot* const st = get_thread_stats();
    if (st->in_materialize != 0u || st->in_shadow_verify != 0u) {
        if (g_pm.orig_rebuild_popgroup) {
            g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
        }
        return;
    }

    if (g_mod_map_overflow.load(std::memory_order_acquire) != 0u || !pg_ptr || !node_ptr) {
        ++st->lazy_rebuilds_fallback;
        if (g_pm.orig_rebuild_popgroup) {
            g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
        }
        return;
    }

    auto* const pg   = static_cast<uint8_t*>(pg_ptr);
    auto* const node = static_cast<uint8_t*>(node_ptr);
    if (node != pg + kPopGroupModNodeOff) {
        ++st->lazy_rebuilds_fallback;
        if (g_pm.orig_rebuild_popgroup) {
            g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
        }
        return;
    }

    uint32_t slot_idx = 0u;
    uint32_t handle   = 0u;
    if (!validate_live_popgroup(pg, &slot_idx, &handle)) {
        ++st->lazy_rebuilds_fallback;
        if (g_pm.orig_rebuild_popgroup) {
            g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
        }
        return;
    }

    uint8_t* const mod         = pg + kPopGroupModOff;
    const int32_t  saved_track = *reinterpret_cast<const int32_t*>(mod + kModTrackDepthOff);
    if (saved_track <= 0) {
        g_elided_slots[slot_idx].store(0u, std::memory_order_release);
        ++st->lazy_rebuilds_fallback;
        if (g_pm.orig_rebuild_popgroup) {
            g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
        }
        return;
    }

    mod_map_upsert(reinterpret_cast<uintptr_t>(mod), slot_idx);
    if (g_mod_map_overflow.load(std::memory_order_acquire) != 0u) {
        g_elided_slots[slot_idx].store(0u, std::memory_order_release);
        ++st->lazy_rebuilds_fallback;
        if (g_pm.orig_rebuild_popgroup) {
            g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
        }
        return;
    }

    g_elided_slots[slot_idx].store(0u, std::memory_order_release);

    // Elide m_Children construction during simulation rebuilds (`[mod + 0xA8] = 0`)
    *reinterpret_cast<int32_t*>(mod + kModTrackDepthOff) = 0;
    if (g_pm.orig_rebuild_popgroup) {
        g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
    }
    *reinterpret_cast<int32_t*>(mod + kModTrackDepthOff) = saved_track;

    ++st->lazy_rebuilds_elided;
    const uint64_t tag = encode_elided_tag(handle, pg);

    if (__builtin_expect(g_pm.verify_enabled, 0) && g_pm.orig_rebuild_popgroup) {
        ModSimSnapshot lazy_snap;
        if (lazy_snap.capture(mod)) {
            st->in_shadow_verify = 1u;
            g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
            ++st->verify_checks;
            if (!lazy_snap.equals(mod)) {
                ++st->verify_mismatches;
                st->in_shadow_verify = 0u;
                return;
            }
            // Re-establish clean elided state (`m_Children` empty, `[mod + 0xA8] == saved_track`)
            invoke_mod_clear_virtual(mod, node + kModNodeFreelistOff);
            *reinterpret_cast<int32_t*>(mod + kModTrackDepthOff) = 0;
            g_pm.orig_rebuild_popgroup(pg_ptr, node_ptr);
            *reinterpret_cast<int32_t*>(mod + kModTrackDepthOff) = saved_track;
            st->in_shadow_verify = 0u;
        }
    }

    g_elided_slots[slot_idx].store(tag, std::memory_order_release);
}

// ----------------------------------------------------------------------------
// Hermetic Test & Telemetry API
// ----------------------------------------------------------------------------

void* get_tooltip_reader_thunk(size_t slot_idx) noexcept {
    if (slot_idx >= kNumTooltipReaderHooks) {
        return nullptr;
    }
    return kTooltipThunkTable[slot_idx];
}

bool is_slot_currently_elided(uint32_t slot_idx) noexcept {
    if (!g_elided_slots || slot_idx >= kMaxPopGroupSlots) {
        return false;
    }
    return g_elided_slots[slot_idx].load(std::memory_order_acquire) != 0u;
}

void reset_stats() noexcept {
    const uint32_t n = g_stat_slot_count.load(std::memory_order_acquire);
    const uint32_t limit = (n < kMaxStatThreads) ? n : kMaxStatThreads;
    for (uint32_t i = 0; i < limit; ++i) {
        ThreadStatsSlot& s = g_stat_slots[i];
        s.dual_lookup_calls             = 0;
        s.single_lookup_calls           = 0;
        s.add_entry_unscaled_calls      = 0;
        s.add_entry_scaled_calls        = 0;
        s.add_entry_hits                = 0;
        s.add_entry_inline_appends      = 0;
        s.add_entry_growth_fallbacks    = 0;
        s.add_mod_calls                 = 0;
        s.add_mod_fast_notrack          = 0;
        s.copy_scaled_calls             = 0;
        s.copy_scaled_neon_bulk         = 0;
        s.clear_calls                   = 0;
        s.clear_devirt_noops            = 0;
        s.clear_devirt_pooled           = 0;
        s.add_child_node_calls          = 0;
        s.add_child_leaf_skips          = 0;
        s.add_scaled_child_calls        = 0;
        s.add_scaled_leaf_skips         = 0;
        s.lazy_rebuilds_elided          = 0;
        s.lazy_rebuilds_fallback        = 0;
        s.lazy_tooltip_materializations = 0;
        s.lazy_sim_restores             = 0;
        s.verify_checks                 = 0;
        s.verify_mismatches             = 0;
    }
}

MacPopmodStatsSnapshot get_stats_snapshot() noexcept {
    MacPopmodStatsSnapshot out{};
    const uint32_t n = g_stat_slot_count.load(std::memory_order_acquire);
    const uint32_t limit = (n < kMaxStatThreads) ? n : kMaxStatThreads;
    for (uint32_t i = 0; i < limit; ++i) {
        const ThreadStatsSlot& s = g_stat_slots[i];
        out.dual_lookup_calls             += s.dual_lookup_calls;
        out.single_lookup_calls           += s.single_lookup_calls;
        out.add_entry_unscaled_calls      += s.add_entry_unscaled_calls;
        out.add_entry_scaled_calls        += s.add_entry_scaled_calls;
        out.add_entry_hits                += s.add_entry_hits;
        out.add_entry_inline_appends      += s.add_entry_inline_appends;
        out.add_entry_growth_fallbacks    += s.add_entry_growth_fallbacks;
        out.add_mod_calls                 += s.add_mod_calls;
        out.add_mod_fast_notrack          += s.add_mod_fast_notrack;
        out.copy_scaled_calls             += s.copy_scaled_calls;
        out.copy_scaled_neon_bulk         += s.copy_scaled_neon_bulk;
        out.clear_calls                   += s.clear_calls;
        out.clear_devirt_noops            += s.clear_devirt_noops;
        out.clear_devirt_pooled           += s.clear_devirt_pooled;
        out.add_child_node_calls          += s.add_child_node_calls;
        out.add_child_leaf_skips          += s.add_child_leaf_skips;
        out.add_scaled_child_calls        += s.add_scaled_child_calls;
        out.add_scaled_leaf_skips         += s.add_scaled_leaf_skips;
        out.lazy_rebuilds_elided          += s.lazy_rebuilds_elided;
        out.lazy_rebuilds_fallback        += s.lazy_rebuilds_fallback;
        out.lazy_tooltip_materializations += s.lazy_tooltip_materializations;
        out.lazy_sim_restores             += s.lazy_sim_restores;
        out.verify_checks                 += s.verify_checks;
        out.verify_mismatches             += s.verify_mismatches;
    }
    return out;
}

bool init_hermetic_test_mode(const MacPopmodHermeticConfig& cfg) noexcept {
    shutdown_hermetic_test_mode();
    if (!allocate_lazy_tables()) {
        return false;
    }
    reset_stats();

    g_pm.test_mode                = true;
    g_pm.installed                = true;
    g_pm.lookup_active            = true;
    g_pm.modops_active            = true;
    g_pm.lazy_active              = (cfg.orig_rebuild_popgroup != nullptr);
    g_pm.verify_enabled           = cfg.enable_verify;

    g_pm.test_mod_defs_base       = cfg.mod_defs_base;
    g_pm.test_mod_node_mgr        = cfg.mod_node_mgr;
    g_pm.test_popgroup_pool       = cfg.popgroup_pool;
    g_pm.test_popgroup_null       = cfg.popgroup_null_sentinel;
    g_pm.empty_ref_string         = cfg.empty_ref_string;

    g_pm.fn_base_is_empty         = cfg.fn_base_is_empty;
    g_pm.fn_noop_release          = cfg.fn_noop_release;
    g_pm.fn_pooled_release        = cfg.fn_pooled_release;
    g_pm.fn_ensure_updated        = cfg.fn_ensure_updated;
    g_pm.fn_mark_dirty            = cfg.fn_mark_dirty;
    g_pm.fn_register_child_link   = cfg.fn_register_child_link;
    g_pm.fn_mutex_lock            = cfg.fn_mutex_lock;
    g_pm.fn_mutex_unlock          = cfg.fn_mutex_unlock;

    g_pm.orig_rebuild_popgroup    = cfg.orig_rebuild_popgroup;
    g_pm.orig_ship_dual_lookup    = cfg.orig_ship_dual_lookup;
    g_pm.orig_mod_value_lookup    = cfg.orig_mod_value_lookup;
    g_pm.orig_add_entry_unscaled  = cfg.orig_add_entry_unscaled;
    g_pm.orig_add_entry_scaled    = cfg.orig_add_entry_scaled;
    g_pm.orig_add_modifier        = cfg.orig_add_modifier;
    g_pm.orig_copy_scaled         = cfg.orig_copy_scaled;
    g_pm.orig_mod_clear           = cfg.orig_mod_clear;

    for (size_t i = 0; i < kNumTooltipReaderHooks; ++i) {
        g_mac_popmod_orig_tooltip[i] = cfg.orig_tooltip_readers[i];
    }
    return true;
}

void shutdown_hermetic_test_mode() noexcept {
    g_pm = PopmodState{};
    for (size_t i = 0; i < kNumTooltipReaderHooks; ++i) {
        g_mac_popmod_orig_tooltip[i] = nullptr;
    }
    release_lazy_tables();
}

} // namespace popmod

// ============================================================================
// 9. Shared Module Entrypoints (init_opt_mac_popmod / shutdown_opt_mac_popmod)
// ============================================================================

MacModuleStatus init_opt_mac_popmod(const MacContext& ctx) {
    MacModuleStatus status{};
    status.name      = "opt_mac_popmod";
    status.enabled   = mac_env_bool("MTS_OPT_POPMOD", true);
    status.installed = false;
    status.hooks_ok     = 0u;
    status.hooks_failed = 0u;

    if (!status.enabled) {
        std::snprintf(status.detail, sizeof(status.detail), "disabled via MTS_OPT_POPMOD=0");
        return status;
    }
    if (!ctx.exe_base || !ctx.install_detour) {
        std::snprintf(status.detail, sizeof(status.detail), "invalid MacContext (null exe_base/install_detour)");
        return status;
    }

    const bool want_lookup = mac_env_bool("MTS_OPT_POPMOD_LOOKUP", true);
    const bool want_modops = mac_env_bool("MTS_OPT_POPMOD_MODOPS", true);
    const bool want_lazy   = mac_env_bool("MTS_OPT_POPMOD_LAZY", true);
    const bool want_verify = mac_env_bool("MTS_POPMOD_VERIFY", false);

    g_pm = PopmodState{};
    g_pm.exe_base               = ctx.exe_base;
    g_pm.log_fn                 = ctx.log_fn;
    g_pm.verify_enabled         = want_verify;
    g_pm.fn_base_is_empty       = reinterpret_cast<void*>(ctx.exe_base + kFnOffBaseModIsEmpty);
    g_pm.fn_noop_release        = reinterpret_cast<void*>(ctx.exe_base + kFnOffNoopModRelease);
    g_pm.fn_pooled_release      = reinterpret_cast<void*>(ctx.exe_base + kFnOffPooledModRelease);
    g_pm.empty_ref_string       = reinterpret_cast<const void*>(ctx.exe_base + kGlobalOffEmptyRefString);
    g_pm.fn_ensure_updated      = reinterpret_cast<EnsureUpdatedFn>(ctx.exe_base + kFnOffModNodeEnsureUpdated);
    g_pm.fn_mark_dirty          = reinterpret_cast<MarkDirtyFn>(ctx.exe_base + kFnOffModNodeMarkDirty);
    g_pm.fn_register_child_link = reinterpret_cast<RegChildLinkFn>(ctx.exe_base + kFnOffModNodeRegChildLink);
    g_pm.fn_mutex_lock          = reinterpret_cast<MutexFn>(ctx.exe_base + kFnOffPdxMutexLock);
    g_pm.fn_mutex_unlock        = reinterpret_cast<MutexFn>(ctx.exe_base + kFnOffPdxMutexUnlock);

    uintptr_t installed_addrs[32] = {};
    size_t    installed_cnt       = 0;

    auto try_hook = [&](const char* hname, uintptr_t rva, const uint8_t sig[12], void* detour, void** out_orig) -> bool {
        const uintptr_t target = ctx.exe_base + rva;
        if (ctx.install_detour(hname, target, sig, detour, out_orig)) {
            ++status.hooks_ok;
            if (installed_cnt < 32u) {
                installed_addrs[installed_cnt++] = target;
            }
            return true;
        }
        ++status.hooks_failed;
        return false;
    };

    // 1. 4x2 Unrolled ARM NEON Lookup Kernels (2 hooks)
    uint32_t lookup_ok = 0u;
    if (want_lookup) {
        if (try_hook("PopMod_ShipModDualLookup", kRvaShipModDualLookup, kSigShipModDualLookup,
                     reinterpret_cast<void*>(&popmod::detour_ship_mod_dual_lookup),
                     reinterpret_cast<void**>(&g_pm.orig_ship_dual_lookup)))
        {
            ++lookup_ok;
        }
        if (try_hook("PopMod_ModifierValueLookup", kRvaModifierValueLookup, kSigModifierValueLookup,
                     reinterpret_cast<void*>(&popmod::detour_mod_value_lookup),
                     reinterpret_cast<void**>(&g_pm.orig_mod_value_lookup)))
        {
            ++lookup_ok;
        }
        g_pm.lookup_active = (lookup_ok > 0u);
    }

    // 2. NEON CModifier / CModifierNode Operations (7 hooks)
    uint32_t modops_ok = 0u;
    if (want_modops) {
        const bool ok_u = try_hook("PopMod_AddEntryUnscaled", kRvaModAddEntryUnscaled, kSigModAddEntryUnscaled,
                                   reinterpret_cast<void*>(&popmod::detour_add_entry_unscaled),
                                   reinterpret_cast<void**>(&g_pm.orig_add_entry_unscaled));
        const bool ok_s = try_hook("PopMod_AddEntryScaled", kRvaModAddEntryScaled, kSigModAddEntryScaled,
                                   reinterpret_cast<void*>(&popmod::detour_add_entry_scaled),
                                   reinterpret_cast<void**>(&g_pm.orig_add_entry_scaled));
        const bool ok_m = try_hook("PopMod_AddModifier", kRvaModAddModifier, kSigModAddModifier,
                                   reinterpret_cast<void*>(&popmod::detour_add_modifier),
                                   reinterpret_cast<void**>(&g_pm.orig_add_modifier));
        const bool ok_c = try_hook("PopMod_CopyScaled", kRvaModCopyScaled, kSigModCopyScaled,
                                   reinterpret_cast<void*>(&popmod::detour_copy_scaled),
                                   reinterpret_cast<void**>(&g_pm.orig_copy_scaled));
        const bool ok_x = try_hook("PopMod_Clear", kRvaModClear, kSigModClear,
                                   reinterpret_cast<void*>(&popmod::detour_mod_clear),
                                   reinterpret_cast<void**>(&g_pm.orig_mod_clear));
        const bool ok_n = try_hook("PopMod_AddChildNode", kRvaModNodeAddChild, kSigModNodeAddChild,
                                   reinterpret_cast<void*>(&popmod::detour_add_child_node),
                                   reinterpret_cast<void**>(&g_pm.orig_add_child_node));
        const bool ok_e = try_hook("PopMod_AddScaledChild", kRvaModNodeAddScaledChild, kSigModNodeAddScaledChild,
                                   reinterpret_cast<void*>(&popmod::detour_add_scaled_child_entry),
                                   reinterpret_cast<void**>(&g_pm.orig_add_scaled_child));
        modops_ok = static_cast<uint32_t>(ok_u) + static_cast<uint32_t>(ok_s) + static_cast<uint32_t>(ok_m) +
                    static_cast<uint32_t>(ok_c) + static_cast<uint32_t>(ok_x) + static_cast<uint32_t>(ok_n) +
                    static_cast<uint32_t>(ok_e);
        // Require AddEntryUnscaled + AddEntryScaled trampolines before activating modops fast path
        g_pm.modops_active = ok_u && ok_s && (modops_ok > 0u);
    }

    // 3. All-or-Nothing Stage 8A Lazy Pop-Modifier Tree (12 readers + 1 rebuild = 13 hooks)
    uint32_t lazy_readers_ok = 0u;
    bool     lazy_rebuild_ok = false;
    if (want_lazy && kTooltipThunkTable[0] != nullptr && allocate_lazy_tables()) {
        struct ReaderSpec {
            const char*    name;
            uintptr_t      rva;
            const uint8_t* sig;
            size_t         slot;
        };
        const ReaderSpec kReaders[popmod::kNumTooltipReaderHooks] = {
            {"PopMod_Tooltip_GetTooltip",       kRvaTooltipGetTooltip,       kSigTooltipGetTooltip,       0u},
            {"PopMod_Tooltip_SingleOuter",      kRvaTooltipSingleOuter,      kSigTooltipSingleOuter,      1u},
            {"PopMod_Tooltip_SingleInner",      kRvaTooltipSingleInner,      kSigTooltipSingleInner,      2u},
            {"PopMod_Tooltip_FormattedOuter",   kRvaTooltipFormattedOuter,   kSigTooltipFormattedOuter,   3u},
            {"PopMod_Tooltip_FormattedInner",   kRvaTooltipFormattedInner,   kSigTooltipFormattedInner,   4u},
            {"PopMod_Tooltip_CategoryEntries",  kRvaTooltipCategoryEntries,  kSigTooltipCategoryEntries,  5u},
            {"PopMod_Tooltip_FullChild",        kRvaTooltipFullChild,        kSigTooltipFullChild,        6u},
            {"PopMod_Tooltip_Contributory",     kRvaTooltipContributory,     kSigTooltipContributory,     7u},
            {"PopMod_Tooltip_EconMult1",        kRvaTooltipEconMult1,        kSigTooltipEconMult1,        8u},
            {"PopMod_Tooltip_EconMult2",        kRvaTooltipEconMult2,        kSigTooltipEconMult2,        9u},
            {"PopMod_Tooltip_EconAdd1",         kRvaTooltipEconAdd1,         kSigTooltipEconAdd1,         10u},
            {"PopMod_Tooltip_EconAdd2",         kRvaTooltipEconAdd2,         kSigTooltipEconAdd2,         11u},
        };

        for (const ReaderSpec& rs : kReaders) {
            if (try_hook(rs.name, rs.rva, rs.sig,
                         kTooltipThunkTable[rs.slot],
                         &g_mac_popmod_orig_tooltip[rs.slot]))
            {
                ++lazy_readers_ok;
            }
        }

        // Strict safety invariant: ONLY enable lazy child-tree elision if 100% (12/12)
        // of UI breakdown/tooltip readers were verified and hooked!
        if (lazy_readers_ok == popmod::kNumTooltipReaderHooks) {
            lazy_rebuild_ok = try_hook("PopMod_CPopGroup_RebuildMod",
                                       kRvaPopGroupRebuildMod,
                                       kSigPopGroupRebuildMod,
                                       reinterpret_cast<void*>(&popmod::detour_rebuild_popgroup_mod),
                                       reinterpret_cast<void**>(&g_pm.orig_rebuild_popgroup));
            g_pm.lazy_active = lazy_rebuild_ok;
        }
        if (!g_pm.lazy_active) {
            release_lazy_tables();
        }
    }

    if (status.hooks_failed > 0u) {
        for (size_t i = installed_cnt; i > 0u; --i) {
            if (ctx.uninstall_hook) {
                ctx.uninstall_hook(installed_addrs[i - 1u]);
            }
        }
        g_pm.orig_ship_dual_lookup   = nullptr;
        g_pm.orig_mod_value_lookup   = nullptr;
        g_pm.orig_add_entry_unscaled = nullptr;
        g_pm.orig_add_entry_scaled   = nullptr;
        g_pm.orig_add_modifier       = nullptr;
        g_pm.orig_copy_scaled        = nullptr;
        g_pm.orig_mod_clear          = nullptr;
        g_pm.orig_add_child_node     = nullptr;
        g_pm.orig_add_scaled_child   = nullptr;
        g_pm.orig_rebuild_popgroup   = nullptr;
        for (size_t s = 0u; s < popmod::kNumTooltipReaderHooks; ++s) {
            g_mac_popmod_orig_tooltip[s] = nullptr;
        }
        g_pm.lookup_active = false;
        g_pm.modops_active = false;
        g_pm.lazy_active   = false;
        release_lazy_tables();
        lookup_ok          = 0u;
        modops_ok          = 0u;
        status.hooks_ok    = 0u;
    }

    g_pm.installed   = (status.hooks_ok > 0u && status.hooks_failed == 0u);
    status.installed = g_pm.installed;

    std::snprintf(
        status.detail,
        sizeof(status.detail),
        "neon_lookup=%u/2 modops=%u/7 lazy_tree=%s(%u/12 readers) verify=%d",
        lookup_ok,
        modops_ok,
        g_pm.lazy_active ? "ON" : "OFF",
        lazy_readers_ok,
        want_verify ? 1 : 0);

    if (ctx.log_fn) {
        ctx.log_fn("[stellaris_mt][mac_popmod] %s (hooks_ok=%u hooks_failed=%u)",
                   status.detail, status.hooks_ok, status.hooks_failed);
    }
    return status;
}

void shutdown_opt_mac_popmod() {
    if (g_pm.log_fn && g_pm.installed) {
        const popmod::MacPopmodStatsSnapshot snap = popmod::get_stats_snapshot();
        g_pm.log_fn(
            "[stellaris_mt][mac_popmod] shutdown: dual=%llu single=%llu add_u=%llu add_s=%llu "
            "(hits=%llu app=%llu grow=%llu) add_mod=%llu(notrack=%llu) copy=%llu(neon=%llu) "
            "clear=%llu(noop=%llu pool=%llu) lazy_elided=%llu materialized=%llu restores=%llu "
            "verify=%llu/%llu mismatches",
            static_cast<unsigned long long>(snap.dual_lookup_calls),
            static_cast<unsigned long long>(snap.single_lookup_calls),
            static_cast<unsigned long long>(snap.add_entry_unscaled_calls),
            static_cast<unsigned long long>(snap.add_entry_scaled_calls),
            static_cast<unsigned long long>(snap.add_entry_hits),
            static_cast<unsigned long long>(snap.add_entry_inline_appends),
            static_cast<unsigned long long>(snap.add_entry_growth_fallbacks),
            static_cast<unsigned long long>(snap.add_mod_calls),
            static_cast<unsigned long long>(snap.add_mod_fast_notrack),
            static_cast<unsigned long long>(snap.copy_scaled_calls),
            static_cast<unsigned long long>(snap.copy_scaled_neon_bulk),
            static_cast<unsigned long long>(snap.clear_calls),
            static_cast<unsigned long long>(snap.clear_devirt_noops),
            static_cast<unsigned long long>(snap.clear_devirt_pooled),
            static_cast<unsigned long long>(snap.lazy_rebuilds_elided),
            static_cast<unsigned long long>(snap.lazy_tooltip_materializations),
            static_cast<unsigned long long>(snap.lazy_sim_restores),
            static_cast<unsigned long long>(snap.verify_mismatches),
            static_cast<unsigned long long>(snap.verify_checks));
    }

    g_pm.lookup_active = false;
    g_pm.modops_active = false;
    g_pm.lazy_active   = false;
    g_pm.installed     = false;
    release_lazy_tables();
}

} // namespace mts::mac

// ============================================================================
// 10. End-of-TU Mach-O arm64 AAPCS64 X8-Preserving Naked Tooltip Thunks
//     Placed strictly at the end of the translation unit so file-scope
//     `.section __TEXT,__text` never perturbs compiler __DATA section state!
// ============================================================================
#if defined(__aarch64__) && defined(__APPLE__)

#define MTS_DEFINE_MAC_TOOLTIP_THUNK(SLOT_NUM, BYTE_OFF, LOAD_MOD_INSN)       \
    __asm__(                                                                  \
        ".section __TEXT,__text,regular,pure_instructions\n"                  \
        ".p2align 2\n"                                                        \
        ".private_extern _mts_mac_popmod_tooltip_thunk_" #SLOT_NUM "\n"       \
        "_mts_mac_popmod_tooltip_thunk_" #SLOT_NUM ":\n"                      \
        "    sub  sp, sp, #0xe0\n"                                            \
        "    stp  x0, x1, [sp, #0x00]\n"                                      \
        "    stp  x2, x3, [sp, #0x10]\n"                                      \
        "    stp  x4, x5, [sp, #0x20]\n"                                      \
        "    stp  x6, x7, [sp, #0x30]\n"                                      \
        "    stp  x29, x30, [sp, #0x40]\n"                                    \
        "    str  x8, [sp, #0x50]\n"                                          \
        "    stp  q0, q1, [sp, #0x60]\n"                                      \
        "    stp  q2, q3, [sp, #0x80]\n"                                      \
        "    stp  q4, q5, [sp, #0xa0]\n"                                      \
        "    stp  q6, q7, [sp, #0xc0]\n"                                      \
        "    add  x29, sp, #0x40\n"                                           \
        "    " LOAD_MOD_INSN "\n"                                             \
        "    bl   _mts_mac_popmod_materialize_mod\n"                          \
        "    adrp x16, _g_mac_popmod_orig_tooltip@PAGE\n"                     \
        "    add  x16, x16, _g_mac_popmod_orig_tooltip@PAGEOFF\n"             \
        "    ldr  x16, [x16, #" #BYTE_OFF "]\n"                               \
        "    ldp  q6, q7, [sp, #0xc0]\n"                                      \
        "    ldp  q4, q5, [sp, #0xa0]\n"                                      \
        "    ldp  q2, q3, [sp, #0x80]\n"                                      \
        "    ldp  q0, q1, [sp, #0x60]\n"                                      \
        "    ldr  x8, [sp, #0x50]\n"                                          \
        "    ldp  x29, x30, [sp, #0x40]\n"                                    \
        "    ldp  x6, x7, [sp, #0x30]\n"                                      \
        "    ldp  x4, x5, [sp, #0x20]\n"                                      \
        "    ldp  x2, x3, [sp, #0x10]\n"                                      \
        "    ldp  x0, x1, [sp, #0x00]\n"                                      \
        "    add  sp, sp, #0xe0\n"                                            \
        "    br   x16\n"                                                      \
    );

MTS_DEFINE_MAC_TOOLTIP_THUNK(0,  0,  "nop")
MTS_DEFINE_MAC_TOOLTIP_THUNK(1,  8,  "nop")
MTS_DEFINE_MAC_TOOLTIP_THUNK(2,  16, "nop")
MTS_DEFINE_MAC_TOOLTIP_THUNK(3,  24, "nop")
MTS_DEFINE_MAC_TOOLTIP_THUNK(4,  32, "nop")
MTS_DEFINE_MAC_TOOLTIP_THUNK(5,  40, "nop")
MTS_DEFINE_MAC_TOOLTIP_THUNK(6,  48, "nop")
MTS_DEFINE_MAC_TOOLTIP_THUNK(7,  56, "nop")
MTS_DEFINE_MAC_TOOLTIP_THUNK(8,  64, "mov  x0, x2")
MTS_DEFINE_MAC_TOOLTIP_THUNK(9,  72, "mov  x0, x2")
MTS_DEFINE_MAC_TOOLTIP_THUNK(10, 80, "mov  x0, x3")
MTS_DEFINE_MAC_TOOLTIP_THUNK(11, 88, "mov  x0, x3")

#undef MTS_DEFINE_MAC_TOOLTIP_THUNK

#endif
