#include "opt_s8a_popmod_lazy.h"

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <intrin.h>
#include <malloc.h>

namespace mts::s8 {

namespace {

// ============================================================================
// Audited 12-Byte Machine-Code Signatures (Stellaris v4.6.2, 0x6b12a621)
// Verified via `.github/Scripts/inspect_rva.py --target 4.6.2`
// ============================================================================

constexpr uint8_t kSigS8aRebuildPopGroupMod[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53
};
constexpr uint8_t kSigS8aModGetTooltip[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x50, 0x10, 0x48, 0x89, 0x48, 0x08, 0x55
};
constexpr uint8_t kSigS8aModSingleBreakdown[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigS8aModEntryBreakdown[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x44, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigS8aModFilteredBreakdown[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigS8aEconTooltipMult[12] = {
    0x44, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigS8aEconTooltipAdd2[12] = {
    0x44, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigS8aEconTooltipAdd1[12] = {
    0x44, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigS8aAddStaticModNode[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48
};
constexpr uint8_t kSigS8aAddScaledChildEntry[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};

constexpr S8aPopModLazyVerifyEntry kS8aPopModLazyVerifyTable[] = {
    { "S8A1_RebuildPopGroupMod",   s8a_rva::kS8aRebuildPopGroupMod,   kSigS8aRebuildPopGroupMod,   sizeof(kSigS8aRebuildPopGroupMod),   false },
    { "S8A2_ModGetTooltip",        s8a_rva::kS8aModGetTooltip,        kSigS8aModGetTooltip,        sizeof(kSigS8aModGetTooltip),        false },
    { "S8A3_ModSingleBreakdown",   s8a_rva::kS8aModSingleBreakdown,   kSigS8aModSingleBreakdown,   sizeof(kSigS8aModSingleBreakdown),   false },
    { "S8A4_ModEntryBreakdown",    s8a_rva::kS8aModEntryBreakdown,    kSigS8aModEntryBreakdown,    sizeof(kSigS8aModEntryBreakdown),    false },
    { "S8A5_ModFilteredBreakdown", s8a_rva::kS8aModFilteredBreakdown, kSigS8aModFilteredBreakdown, sizeof(kSigS8aModFilteredBreakdown), false },
    { "S8A6_EconTooltipMult",      s8a_rva::kS8aEconTooltipMult,      kSigS8aEconTooltipMult,      sizeof(kSigS8aEconTooltipMult),      false },
    { "S8A7_EconTooltipAdd2",      s8a_rva::kS8aEconTooltipAdd2,      kSigS8aEconTooltipAdd2,      sizeof(kSigS8aEconTooltipAdd2),      false },
    { "S8A8_EconTooltipAdd1",      s8a_rva::kS8aEconTooltipAdd1,      kSigS8aEconTooltipAdd1,      sizeof(kSigS8aEconTooltipAdd1),      false },
    { "S8A9_AddStaticModNode",     s8a_rva::kS8aAddStaticModNode,     kSigS8aAddStaticModNode,     sizeof(kSigS8aAddStaticModNode),     false },
    { "S8A10_AddScaledChildEntry", s8a_rva::kS8aAddScaledChildEntry,  kSigS8aAddScaledChildEntry,  sizeof(kSigS8aAddScaledChildEntry),  false },
};

// ============================================================================
// Function Pointer Typedefs (Exact Win64 __fastcall ABI)
// ============================================================================

using RebuildPopGroupModFn = void (__fastcall*)(void* pg, void* node);
using ClearModFn           = void (__fastcall*)(void* mod, void* freelist);
using ModAddModifierFn     = void (__fastcall*)(
    void* dst_mod, const void* src_mod, void* freelist,
    int64_t scale, uint32_t inc_mask, uint32_t exc_mask, const void* label_override);
using ModNodeMarkDirtyFn   = void (__fastcall*)(void* dst_node, uint32_t mask);

using ModGetTooltipFn = uintptr_t (__fastcall*)(const void* mod, void* out_str, const void* fmt_opts);
using ModSingleBreakdownFn = uintptr_t (__fastcall*)(
    const void* mod, void* out_str, int32_t mod_id, const void* ctx,
    uintptr_t a5, uintptr_t a6, uintptr_t a7);
using ModEntryBreakdownFn = uintptr_t (__fastcall*)(
    const void* mod, void* out_str, int32_t mod_id, int32_t scale,
    uintptr_t a5, uintptr_t a6);
using ModFilteredBreakdownFn = uintptr_t (__fastcall*)(
    const void* mod, int32_t mod_id, void* out_str, int64_t scale,
    uintptr_t a5, uintptr_t a6, uintptr_t a7);
using EconTooltipMultFn = uintptr_t (__fastcall*)(
    void* a1, void* a2, uintptr_t a3, const void* mod,
    uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8);
using EconTooltipAddFn = uintptr_t (__fastcall*)(
    void* a1, void* a2, void* a3, uintptr_t a4, const void* mod,
    uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9);

using AddStaticModNodeFn = void (__fastcall*)(
    void* dst_node, const void* src_static_mod, int64_t scale, uint32_t inc_mask);
using AddScaledChildEntryFn = void (__fastcall*)(
    void* dst_mod, const void* child_entry, void* freelist, int64_t parent_scale, uint32_t inc_mask);

// ============================================================================
// Cache-Line-Isolated Per-Thread Telemetry & Re-Entrancy State (Zero RFO)
// ============================================================================

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // structure was padded due to alignment specifier (intentional 64B cache-line isolation)
#endif

struct alignas(64) S8aThreadStats {
    S8aThreadStats* next                   = nullptr;
    uint8_t         in_materialize         = 0;
    uint8_t         in_shadow_verify       = 0;
    uint8_t         pad0[6]                = {};

    uint64_t rebuild_calls                 = 0;
    uint64_t rebuild_elided                = 0;
    uint64_t rebuild_in_materialize        = 0;
    uint64_t rebuild_passthrough           = 0;

    uint64_t tooltip_queries               = 0;
    uint64_t tooltip_non_popgroup          = 0;
    uint64_t tooltip_already_materialized  = 0;
    uint64_t tooltip_materialized          = 0;
    uint64_t tooltip_sim_restored          = 0;

    uint64_t add_static_calls              = 0;
    uint64_t add_static_leaf_skips         = 0;
    uint64_t add_static_zero_dirty_skips   = 0;
    uint64_t add_static_mark_dirty_calls   = 0;

    uint64_t add_scaled_calls              = 0;
    uint64_t add_scaled_zero_mask_skips    = 0;
    uint64_t add_scaled_unit_scale_hits    = 0;
    uint64_t add_scaled_zero_scale_hits    = 0;
    uint64_t add_scaled_full_mul_calls     = 0;

    uint64_t verify_checks                 = 0;
    uint64_t verify_mismatches             = 0;
};
static_assert((sizeof(S8aThreadStats) % 64u) == 0u, "S8aThreadStats must be 64B multiple");

#ifdef _MSC_VER
#pragma warning(pop)
#endif

DWORD                        g_s8a_tls_idx      = TLS_OUT_OF_INDEXES;
bool                         g_s8a_fast_teb_tls = false;
std::atomic<S8aThreadStats*> g_s8a_stats_head{ nullptr };
alignas(64) S8aThreadStats   g_s8a_fallback_stats{};

bool probe_fast_teb_tls(DWORD idx) noexcept {
    if (idx >= 64u) {
        return false;
    }
    void* const saved    = TlsGetValue(idx);
    void* const sentinel = reinterpret_cast<void*>(static_cast<uintptr_t>(0x58A058A012345678ULL));
    if (!TlsSetValue(idx, sentinel)) {
        return false;
    }
    const uintptr_t teb_val = __readgsqword(0x1480u + static_cast<DWORD>(idx) * 8u);
    TlsSetValue(idx, saved);
    return teb_val == reinterpret_cast<uintptr_t>(sentinel);
}

__declspec(noinline) S8aThreadStats* alloc_thread_stats_cold() noexcept {
    if (g_s8a_tls_idx == TLS_OUT_OF_INDEXES) {
        return &g_s8a_fallback_stats;
    }
    void* raw = _aligned_malloc(sizeof(S8aThreadStats), 64u);
    if (!raw) {
        return &g_s8a_fallback_stats;
    }
    std::memset(raw, 0, sizeof(S8aThreadStats));
    auto* st = static_cast<S8aThreadStats*>(raw);
    if (!TlsSetValue(g_s8a_tls_idx, st)) {
        _aligned_free(raw);
        return &g_s8a_fallback_stats;
    }
    S8aThreadStats* head = g_s8a_stats_head.load(std::memory_order_relaxed);
    do {
        st->next = head;
    } while (!g_s8a_stats_head.compare_exchange_weak(
        head, st, std::memory_order_release, std::memory_order_relaxed));
    return st;
}

__forceinline S8aThreadStats* get_s8a_stats() noexcept {
    const DWORD idx = g_s8a_tls_idx;
    if (g_s8a_fast_teb_tls && idx < 64u) {
        auto* st = reinterpret_cast<S8aThreadStats*>(__readgsqword(0x1480u + idx * 8u));
        if (st) {
            return st;
        }
        return alloc_thread_stats_cold();
    }
    if (idx != TLS_OUT_OF_INDEXES) {
        auto* st = static_cast<S8aThreadStats*>(TlsGetValue(idx));
        if (st) {
            return st;
        }
        return alloc_thread_stats_cold();
    }
    return &g_s8a_fallback_stats;
}

void ensure_tls_initialized() noexcept {
    if (g_s8a_tls_idx == TLS_OUT_OF_INDEXES) {
        g_s8a_tls_idx      = TlsAlloc();
        g_s8a_fast_teb_tls = (g_s8a_tls_idx != TLS_OUT_OF_INDEXES) && probe_fast_teb_tls(g_s8a_tls_idx);
    }
}

void zero_all_thread_stats() noexcept {
    std::memset(&g_s8a_fallback_stats, 0, sizeof(g_s8a_fallback_stats));
    S8aThreadStats* cur = g_s8a_stats_head.load(std::memory_order_acquire);
    while (cur) {
        S8aThreadStats* const nxt = cur->next;
        const uint8_t saved_mat = cur->in_materialize;
        const uint8_t saved_ver = cur->in_shadow_verify;
        std::memset(cur, 0, sizeof(S8aThreadStats));
        cur->next             = nxt;
        cur->in_materialize   = saved_mat;
        cur->in_shadow_verify = saved_ver;
        cur = nxt;
    }
}

// ============================================================================
// Dynamic Generation-Validated Elision Table & Lock-Free mod_addr -> slot Map
// ============================================================================
// - `g_elided_slots`: VirtualAlloc-reserved array of 1,048,576 x uint64_t
//   (8 MB VA reserved, committed in 64K-slot / 512 KB chunks as CEntityPool
//   capacity grows). Base pointer never moves, eliminating resize races.
//   Entry encoding: `(1ULL << 32) | uint64_t(pg_handle)` when elided, `0` when
//   materialized/clear.
// - `g_mod_keys` / `g_mod_vals`: 524,288-slot lock-free open-addressed flat
//   hash map (`mod_addr -> slot_idx + 1u`). Repeat rebuilds of existing
//   CPopGroups check `keys[idx] == mod_addr && vals[idx] == slot_idx + 1u`
//   with ZERO writes (keeping cache lines Shared across all 12 worker cores).
//   Arbitrary stack/static CModifier* pointers in tooltip readers miss on the
//   first probe (~3 ns) without EVER dereferencing `mod - 0x68`!

constexpr uint32_t kMaxPopGroupSlots   = 1048576u; // 2^20 slots (covers any modded galaxy)
constexpr uint32_t kSlotCommitChunk    = 65536u;   // 64K slots (512 KB) per commit step
constexpr uint32_t kModHashBits        = 19u;
constexpr uint32_t kModHashCap         = (1u << kModHashBits); // 524,288 buckets
constexpr uint32_t kModHashMask        = kModHashCap - 1u;
constexpr uint32_t kModHashMaxProbes   = 64u;
constexpr uint64_t kElidedFlagBit      = (1ULL << 32);

struct S8aRuntimeState {
    bool      enabled          = false;
    bool      installed        = false;
    bool      enable_lazy_cfg  = true;
    bool      enable_addnode   = true;
    bool      lazy_active      = false;
    bool      addnode_active   = false;
    bool      verify_enabled   = false;
    bool      test_mode        = false;
    uintptr_t exe_base         = 0;
    MtLogFn   log_fn           = nullptr;
    DWORD     main_thread_id   = 0;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;

    // Test-mode overrides (null in live game, resolved dynamically via exe_base)
    void*       test_popgroup_pool = nullptr;
    void*       test_popgroup_null = nullptr;
    void*       test_mod_node_mgr  = nullptr;
    const void* test_mod_defs_base = nullptr;
    ClearModFn  test_clear_mod_fn  = nullptr;

    // Internal Stellaris call targets
    ModAddModifierFn   fn_mod_add_mod    = nullptr;
    ModNodeMarkDirtyFn fn_mod_mark_dirty = nullptr;

    // Detour trampolines
    RebuildPopGroupModFn   orig_rebuild_popgroup_mod   = nullptr;
    ModGetTooltipFn        orig_mod_get_tooltip        = nullptr;
    ModSingleBreakdownFn   orig_mod_single_breakdown   = nullptr;
    ModEntryBreakdownFn    orig_mod_entry_breakdown    = nullptr;
    ModFilteredBreakdownFn orig_mod_filtered_breakdown = nullptr;
    EconTooltipMultFn      orig_econ_tooltip_mult      = nullptr;
    EconTooltipAddFn       orig_econ_tooltip_add2      = nullptr;
    EconTooltipAddFn       orig_econ_tooltip_add1      = nullptr;
    AddStaticModNodeFn     orig_add_static_mod_node    = nullptr;
    AddScaledChildEntryFn  orig_add_scaled_child_entry = nullptr;
};

S8aRuntimeState              g_s8a{};
std::atomic<uint64_t>*       g_elided_slots        = nullptr;
std::atomic<uint32_t>        g_committed_slots{ 0u };
SRWLOCK                      g_slot_commit_lock    = SRWLOCK_INIT;

std::atomic<uintptr_t>*      g_mod_keys            = nullptr;
std::atomic<uint32_t>*       g_mod_vals            = nullptr;
std::atomic<uint32_t>        g_mod_map_overflow{ 0u };
std::atomic<uint32_t>        g_verify_logs_emitted{ 0u };

void s8a_logf(const char* fmt, ...) noexcept {
    if (!g_s8a.log_fn) {
        return;
    }
    char buf[512];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    g_s8a.log_fn("%s", buf);
}

__forceinline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

bool init_lazy_tables() noexcept {
    if (!g_elided_slots) {
        void* reserved = VirtualAlloc(
            nullptr,
            static_cast<SIZE_T>(kMaxPopGroupSlots) * sizeof(std::atomic<uint64_t>),
            MEM_RESERVE,
            PAGE_READWRITE);
        if (!reserved) {
            return false;
        }
        if (!VirtualAlloc(
                reserved,
                static_cast<SIZE_T>(kSlotCommitChunk) * sizeof(std::atomic<uint64_t>),
                MEM_COMMIT,
                PAGE_READWRITE))
        {
            VirtualFree(reserved, 0, MEM_RELEASE);
            return false;
        }
        g_elided_slots = static_cast<std::atomic<uint64_t>*>(reserved);
        g_committed_slots.store(kSlotCommitChunk, std::memory_order_release);
    }

    if (!g_mod_keys) {
        void* keys_mem = VirtualAlloc(
            nullptr,
            static_cast<SIZE_T>(kModHashCap) * sizeof(std::atomic<uintptr_t>),
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE);
        if (!keys_mem) {
            return false;
        }
        g_mod_keys = static_cast<std::atomic<uintptr_t>*>(keys_mem);
    }

    if (!g_mod_vals) {
        void* vals_mem = VirtualAlloc(
            nullptr,
            static_cast<SIZE_T>(kModHashCap) * sizeof(std::atomic<uint32_t>),
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE);
        if (!vals_mem) {
            return false;
        }
        g_mod_vals = static_cast<std::atomic<uint32_t>*>(vals_mem);
    }

    return true;
}

void clear_lazy_tables() noexcept {
    const uint32_t committed = g_committed_slots.load(std::memory_order_acquire);
    if (g_elided_slots && committed > 0u) {
        std::memset(g_elided_slots, 0, static_cast<size_t>(committed) * sizeof(uint64_t));
    }
    if (g_mod_keys) {
        std::memset(g_mod_keys, 0, static_cast<size_t>(kModHashCap) * sizeof(uintptr_t));
    }
    if (g_mod_vals) {
        std::memset(g_mod_vals, 0, static_cast<size_t>(kModHashCap) * sizeof(uint32_t));
    }
    g_mod_map_overflow.store(0u, std::memory_order_release);
}

void free_lazy_tables() noexcept {
    if (g_elided_slots) {
        VirtualFree(g_elided_slots, 0, MEM_RELEASE);
        g_elided_slots = nullptr;
    }
    g_committed_slots.store(0u, std::memory_order_release);
    if (g_mod_keys) {
        VirtualFree(g_mod_keys, 0, MEM_RELEASE);
        g_mod_keys = nullptr;
    }
    if (g_mod_vals) {
        VirtualFree(g_mod_vals, 0, MEM_RELEASE);
        g_mod_vals = nullptr;
    }
    g_mod_map_overflow.store(0u, std::memory_order_release);
}

__declspec(noinline) bool commit_elided_slots_cold(uint32_t slot_idx) noexcept {
    if (!g_elided_slots || slot_idx >= kMaxPopGroupSlots) {
        return false;
    }
    AcquireSRWLockExclusive(&g_slot_commit_lock);
    uint32_t cur = g_committed_slots.load(std::memory_order_relaxed);
    if (slot_idx >= cur) {
        uint64_t target = (static_cast<uint64_t>(slot_idx) + kSlotCommitChunk) &
                          ~static_cast<uint64_t>(kSlotCommitChunk - 1u);
        if (target > kMaxPopGroupSlots) {
            target = kMaxPopGroupSlots;
        }
        const SIZE_T add_bytes = static_cast<SIZE_T>(target - cur) * sizeof(std::atomic<uint64_t>);
        void* ok = VirtualAlloc(
            reinterpret_cast<uint8_t*>(g_elided_slots) + static_cast<SIZE_T>(cur) * sizeof(std::atomic<uint64_t>),
            add_bytes,
            MEM_COMMIT,
            PAGE_READWRITE);
        if (!ok) {
            ReleaseSRWLockExclusive(&g_slot_commit_lock);
            return false;
        }
        cur = static_cast<uint32_t>(target);
        g_committed_slots.store(cur, std::memory_order_release);
    }
    ReleaseSRWLockExclusive(&g_slot_commit_lock);
    return true;
}

__forceinline bool ensure_elided_slot_committed(uint32_t slot_idx) noexcept {
    if (slot_idx < g_committed_slots.load(std::memory_order_acquire)) {
        return true;
    }
    return commit_elided_slots_cold(slot_idx);
}

__forceinline void mod_map_upsert(uintptr_t mod_addr, uint32_t slot_idx) noexcept {
    if (!g_mod_keys || !g_mod_vals || mod_addr == 0u) {
        return;
    }
    const uint32_t encoded_val = slot_idx + 1u;
    uint32_t idx = static_cast<uint32_t>(mix64(static_cast<uint64_t>(mod_addr))) & kModHashMask;
    for (uint32_t probe = 0; probe < kModHashMaxProbes; ++probe) {
        uintptr_t cur_key = g_mod_keys[idx].load(std::memory_order_acquire);
        if (cur_key == mod_addr) {
            // Read-before-write keeps cache lines in Shared MESI state across cores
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

__forceinline bool mod_map_lookup(uintptr_t mod_addr, uint32_t* out_slot_idx) noexcept {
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
// Global Pointer Resolvers (Live PE64 Globals or Hermetic Test Overrides)
// ============================================================================

__forceinline uint8_t* resolve_popgroup_pool() noexcept {
    if (g_s8a.test_mode) {
        return static_cast<uint8_t*>(g_s8a.test_popgroup_pool);
    }
    if (!g_s8a.exe_base) {
        return nullptr;
    }
    return *reinterpret_cast<uint8_t* const*>(g_s8a.exe_base + s8a_rva::kS8aPopGroupPoolPtr);
}

__forceinline const void* resolve_popgroup_null_sentinel() noexcept {
    if (g_s8a.test_mode) {
        return g_s8a.test_popgroup_null;
    }
    if (!g_s8a.exe_base) {
        return nullptr;
    }
    return *reinterpret_cast<const void* const*>(g_s8a.exe_base + s8a_rva::kS8aPopGroupNullPtr);
}

__forceinline uint8_t* resolve_mod_node_mgr() noexcept {
    if (g_s8a.test_mode) {
        return static_cast<uint8_t*>(g_s8a.test_mod_node_mgr);
    }
    if (!g_s8a.exe_base) {
        return nullptr;
    }
    return *reinterpret_cast<uint8_t* const*>(g_s8a.exe_base + s8a_rva::kS8aModNodeManagerPtr);
}

__forceinline const uint8_t* resolve_mod_defs_base() noexcept {
    if (g_s8a.test_mode) {
        return static_cast<const uint8_t*>(g_s8a.test_mod_defs_base);
    }
    if (!g_s8a.exe_base) {
        return nullptr;
    }
    return *reinterpret_cast<const uint8_t* const*>(g_s8a.exe_base + s8a_rva::kS8aModDefsTablePtr);
}

__forceinline void invoke_clear_mod(uint8_t* mod, uint8_t* freelist) noexcept {
    if (g_s8a.test_clear_mod_fn) {
        g_s8a.test_clear_mod_fn(mod, freelist);
        return;
    }
    void* const* vtbl = *reinterpret_cast<void* const* const*>(mod);
    if (vtbl && vtbl[s8a_rva::kModClearVfnIndex]) {
        auto fn = reinterpret_cast<ClearModFn>(vtbl[s8a_rva::kModClearVfnIndex]);
        fn(mod, freelist);
    }
}

// ============================================================================
// Simulation Array Snapshot Helper (Preserves 100% Bit-Exact m_Ids & m_Vals)
// ============================================================================

struct alignas(8) ModVal16 {
    uint64_t lo;
    uint64_t hi;
};
static_assert(sizeof(ModVal16) == 16u, "ModVal16 must be 16 bytes");

struct ModSimSnapshot {
    static constexpr int32_t kInlineCap = 64;
    int32_t   ids_inline[kInlineCap];
    ModVal16  vals_inline[kInlineCap];
    int32_t*  ids_heap  = nullptr;
    ModVal16* vals_heap = nullptr;
    int32_t   ids_len   = 0;
    int32_t   vals_len  = 0;
    bool      valid     = false;

    ~ModSimSnapshot() {
        if (ids_heap) {
            std::free(ids_heap);
        }
        if (vals_heap) {
            std::free(vals_heap);
        }
    }

    int32_t*       ids_buf() noexcept       { return ids_heap ? ids_heap : ids_inline; }
    const int32_t* ids_buf() const noexcept { return ids_heap ? ids_heap : ids_inline; }
    ModVal16*       vals_buf() noexcept       { return vals_heap ? vals_heap : vals_inline; }
    const ModVal16* vals_buf() const noexcept { return vals_heap ? vals_heap : vals_inline; }

    bool capture(const uint8_t* mod) noexcept {
        const int32_t n_ids  = *reinterpret_cast<const int32_t*>(mod + s8a_rva::kModIdsSizeOff);
        const int32_t n_vals = *reinterpret_cast<const int32_t*>(mod + s8a_rva::kModValsSizeOff);
        if (n_ids < 0 || n_vals < 0 || n_ids > 65536 || n_vals > 65536) {
            return false;
        }
        const int32_t*  src_ids  = *reinterpret_cast<const int32_t* const*>(mod + s8a_rva::kModIdsDataOff);
        const ModVal16* src_vals = *reinterpret_cast<const ModVal16* const*>(mod + s8a_rva::kModValsDataOff);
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
            vals_heap = static_cast<ModVal16*>(std::malloc(static_cast<size_t>(n_vals) * sizeof(ModVal16)));
            if (!vals_heap) {
                return false;
            }
        }
        if (n_ids > 0) {
            std::memcpy(ids_buf(), src_ids, static_cast<size_t>(n_ids) * sizeof(int32_t));
        }
        if (n_vals > 0) {
            std::memcpy(vals_buf(), src_vals, static_cast<size_t>(n_vals) * sizeof(ModVal16));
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
        const int32_t n_ids  = *reinterpret_cast<const int32_t*>(mod + s8a_rva::kModIdsSizeOff);
        const int32_t n_vals = *reinterpret_cast<const int32_t*>(mod + s8a_rva::kModValsSizeOff);
        if (n_ids != ids_len || n_vals != vals_len) {
            return false;
        }
        if (n_ids > 0) {
            const int32_t* cur_ids = *reinterpret_cast<const int32_t* const*>(mod + s8a_rva::kModIdsDataOff);
            if (!cur_ids || std::memcmp(cur_ids, ids_buf(), static_cast<size_t>(n_ids) * sizeof(int32_t)) != 0) {
                return false;
            }
        }
        if (n_vals > 0) {
            const ModVal16* cur_vals = *reinterpret_cast<const ModVal16* const*>(mod + s8a_rva::kModValsDataOff);
            if (!cur_vals || std::memcmp(cur_vals, vals_buf(), static_cast<size_t>(n_vals) * sizeof(ModVal16)) != 0) {
                return false;
            }
        }
        return true;
    }

    bool restore_if_fits(uint8_t* mod) const noexcept {
        if (!valid) {
            return false;
        }
        const int32_t cap_ids  = *reinterpret_cast<const int32_t*>(mod + s8a_rva::kModIdsCapOff);
        const int32_t cap_vals = *reinterpret_cast<const int32_t*>(mod + s8a_rva::kModValsCapOff);
        if (ids_len > cap_ids || vals_len > cap_vals) {
            return false;
        }
        int32_t*  dst_ids  = *reinterpret_cast<int32_t**>(mod + s8a_rva::kModIdsDataOff);
        ModVal16* dst_vals = *reinterpret_cast<ModVal16**>(mod + s8a_rva::kModValsDataOff);
        if ((ids_len > 0 && !dst_ids) || (vals_len > 0 && !dst_vals)) {
            return false;
        }
        if (ids_len > 0) {
            std::memcpy(dst_ids, ids_buf(), static_cast<size_t>(ids_len) * sizeof(int32_t));
        }
        if (vals_len > 0) {
            std::memcpy(dst_vals, vals_buf(), static_cast<size_t>(vals_len) * sizeof(ModVal16));
        }
        *reinterpret_cast<int32_t*>(mod + s8a_rva::kModIdsSizeOff)  = ids_len;
        *reinterpret_cast<int32_t*>(mod + s8a_rva::kModValsSizeOff) = vals_len;
        return true;
    }
};

// ============================================================================
// On-Demand Tooltip Materializer (CEntityPool-Verified, Zero Invalid Derefs)
// ============================================================================

__declspec(noinline) void materialize_popgroup_provenance_cold(
    uint8_t*       pg,
    uint32_t       slot_idx,
    uint64_t       expected_tag,
    S8aThreadStats* st) noexcept
{
    if (!g_s8a.orig_rebuild_popgroup_mod) {
        return;
    }

    uint8_t* const node    = pg + s8a_rva::kPopGroupModNodeOff;
    uint8_t* const mut_mod = pg + s8a_rva::kPopGroupModOff;
    auto* const    srw     = reinterpret_cast<PSRWLOCK>(node + s8a_rva::kModNodeSrwLockOff);

    AcquireSRWLockExclusive(srw);

    const uint32_t cur_handle = *reinterpret_cast<const uint32_t*>(pg + s8a_rva::kPopGroupHandleOff);
    const uint8_t  cur_flags  = *reinterpret_cast<const uint8_t*>(pg + s8a_rva::kPopGroupFlagsOff);
    const uint64_t cur_tag    = g_elided_slots[slot_idx].load(std::memory_order_acquire);
    const uint64_t want_tag   = kElidedFlagBit | static_cast<uint64_t>(cur_handle);

    if ((cur_flags & 1u) != 0u || want_tag != expected_tag || cur_tag != expected_tag) {
        ReleaseSRWLockExclusive(srw);
        ++st->tooltip_already_materialized;
        return;
    }

    // Snapshot authoritative simulation m_Ids & m_Vals so UI tooltip hover can
    // NEVER diverge simulation state even if an input drifted mid-tick.
    ModSimSnapshot pre_sim{};
    const bool have_snapshot = pre_sim.capture(mut_mod);

    int32_t saved_track = *reinterpret_cast<const int32_t*>(mut_mod + s8a_rva::kModTrackDepthOff);
    if (saved_track <= 0) {
        saved_track = 1;
    }

    // Clear existing m_Ids / m_Vals / m_Children before re-running RebuildModifierNode
    // so modifier values are not accumulated twice.
    invoke_clear_mod(mut_mod, node + s8a_rva::kModNodeFreelistOff);
    *reinterpret_cast<int32_t*>(mut_mod + s8a_rva::kModTrackDepthOff) = saved_track;

    // If running on main UI thread outside parallel CModifierNodeManager::Update,
    // temporarily suppress mgr->m_bTrackDirtyOnAdd ([mgr + 0x988]) so materializing
    // this leaf node cannot spuriously enqueue dirty nodes or scan category defs.
    uint8_t* const mgr = resolve_mod_node_mgr();
    uint8_t saved_mgr_track = 0u;
    bool    restored_mgr    = false;
    if (mgr && g_s8a.main_thread_id != 0u && GetCurrentThreadId() == g_s8a.main_thread_id) {
        saved_mgr_track = mgr[s8a_rva::kModMgrTrackDirtyOff];
        if (saved_mgr_track != 0u) {
            mgr[s8a_rva::kModMgrTrackDirtyOff] = 0u;
            restored_mgr = true;
        }
    }

    const uint8_t prev_in_mat = st->in_materialize;
    st->in_materialize = 1u;
    g_s8a.orig_rebuild_popgroup_mod(pg, node);
    st->in_materialize = prev_in_mat;

    if (restored_mgr) {
        mgr[s8a_rva::kModMgrTrackDirtyOff] = saved_mgr_track;
    }

    *reinterpret_cast<int32_t*>(mut_mod + s8a_rva::kModTrackDepthOff) = saved_track;

    if (have_snapshot && !pre_sim.equals(mut_mod)) {
        const uint8_t node_dirty = *reinterpret_cast<const uint8_t*>(node + s8a_rva::kModNodeDirtyOff);
        if (node_dirty == 0u && pre_sim.restore_if_fits(mut_mod)) {
            ++st->tooltip_sim_restored;
        }
    }

    uint64_t expected_clear = expected_tag;
    g_elided_slots[slot_idx].compare_exchange_strong(
        expected_clear, 0ULL, std::memory_order_release, std::memory_order_relaxed);
    ++st->tooltip_materialized;

    ReleaseSRWLockExclusive(srw);
}

__forceinline void maybe_materialize_for_tooltip(const void* mod) noexcept {
    if (!g_s8a.lazy_active || !mod || !g_elided_slots) {
        return;
    }
    S8aThreadStats* const st = get_s8a_stats();
    if (st->in_materialize != 0u || st->in_shadow_verify != 0u) {
        return;
    }
    ++st->tooltip_queries;

    uint8_t* const pool = resolve_popgroup_pool();
    if (!pool) {
        ++st->tooltip_non_popgroup;
        return;
    }

    const uintptr_t mod_addr = reinterpret_cast<uintptr_t>(mod);
    uint32_t slot_idx = 0u;
    bool found = mod_map_lookup(mod_addr, &slot_idx);

    if (!found && g_mod_map_overflow.load(std::memory_order_acquire) != 0u) {
        // Rare 100-hour-campaign overflow fallback: `mod` is a valid CModifier*
        // passed to GetTooltip; only scan CEntityPool pointer array if m_Children is empty.
        if (*reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(mod) + s8a_rva::kModChildrenSizeOff) == 0) {
            const uint32_t pool_cap = *reinterpret_cast<const uint32_t*>(pool + s8a_rva::kPoolCapacityOff);
            const int32_t  max_id   = *reinterpret_cast<const int32_t*>(pool + s8a_rva::kPoolMaxIdOff);
            const uint8_t* slots    = *reinterpret_cast<const uint8_t* const*>(pool + s8a_rva::kPoolSlotsPtrOff);
            if (slots && max_id >= 0) {
                const uint32_t lim = (static_cast<uint32_t>(max_id) < pool_cap)
                                         ? (static_cast<uint32_t>(max_id) + 1u)
                                         : pool_cap;
                for (uint32_t i = 0; i < lim; ++i) {
                    const uint8_t* cand = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(i) * 16u + 8u);
                    if (cand && reinterpret_cast<uintptr_t>(cand + s8a_rva::kPopGroupModOff) == mod_addr) {
                        slot_idx = i;
                        found    = true;
                        break;
                    }
                }
            }
        }
    }

    if (!found) {
        ++st->tooltip_non_popgroup;
        return;
    }

    // Verify `slot_idx` against CEntityPool<CPopGroup> BEFORE touching `pg` fields
    const uint32_t pool_cap  = *reinterpret_cast<const uint32_t*>(pool + s8a_rva::kPoolCapacityOff);
    const uint32_t committed = g_committed_slots.load(std::memory_order_acquire);
    if (slot_idx >= pool_cap || slot_idx >= committed) {
        ++st->tooltip_non_popgroup;
        return;
    }

    const uint8_t* const slots_base = *reinterpret_cast<const uint8_t* const*>(pool + s8a_rva::kPoolSlotsPtrOff);
    if (!slots_base) {
        ++st->tooltip_non_popgroup;
        return;
    }

    uint8_t* const pg = *reinterpret_cast<uint8_t* const*>(slots_base + static_cast<size_t>(slot_idx) * 16u + 8u);
    const void* const null_sentinel = resolve_popgroup_null_sentinel();
    if (!pg || pg == null_sentinel || (pg + s8a_rva::kPopGroupModOff) != static_cast<const uint8_t*>(mod)) {
        ++st->tooltip_non_popgroup;
        return;
    }

    // `pg` is now 100% verified to be an active CPopGroup in CEntityPool<CPopGroup>
    const uint32_t pg_handle = *reinterpret_cast<const uint32_t*>(pg + s8a_rva::kPopGroupHandleOff);
    if ((pg_handle & 0x00FFFFFFu) != slot_idx ||
        ((*reinterpret_cast<const uint8_t*>(pg + s8a_rva::kPopGroupFlagsOff)) & 1u) != 0u)
    {
        ++st->tooltip_non_popgroup;
        return;
    }

    const uint64_t expected_tag = kElidedFlagBit | static_cast<uint64_t>(pg_handle);
    if (g_elided_slots[slot_idx].load(std::memory_order_acquire) != expected_tag) {
        ++st->tooltip_already_materialized;
        return;
    }

    materialize_popgroup_provenance_cold(pg, slot_idx, expected_tag, st);
}

// ============================================================================
// Fixed-Point 100000 Helper (Exact Mirror of 0x006ee28c..0x006ee314)
// ============================================================================

__forceinline int64_t div_100000_magic(int64_t x) noexcept {
    constexpr int64_t kMagic = 0x29f16b11c6d1e109LL;
    int64_t hi = 0;
    (void)_mul128(x, kMagic, &hi);
    const int64_t q    = hi >> 14;
    const int64_t sign = static_cast<int64_t>(static_cast<uint64_t>(q) >> 63);
    return q + sign;
}

} // namespace

// ============================================================================
// Exported Pure Math Helpers
// ============================================================================

int64_t s8a_fixed_mul_100000_ref(int64_t r10, int64_t r9) noexcept {
    constexpr uint64_t kBias  = 0xb504f333ULL;
    constexpr uint64_t kLimit = 0x16a09e666ULL;
    const uint64_t u_r9  = static_cast<uint64_t>(r9)  + kBias;
    const uint64_t u_r10 = static_cast<uint64_t>(r10) + kBias;
    if (u_r9 <= kLimit && u_r10 <= kLimit) {
        const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(r10) * static_cast<uint64_t>(r9));
        return div_100000_magic(prod);
    }
    const int64_t r8      = (r10 < r9) ? r9 : r10;
    const int64_t r10_min = (r10 > r9) ? r9 : r10;
    const int64_t q1      = div_100000_magic(r8);
    const int64_t q1_mul  = static_cast<int64_t>(static_cast<uint64_t>(q1) * 100000ULL);
    const int64_t rem     = static_cast<int64_t>(static_cast<uint64_t>(r8) - static_cast<uint64_t>(q1_mul));
    const int64_t c1      = static_cast<int64_t>(static_cast<uint64_t>(q1) * static_cast<uint64_t>(r10_min));
    const int64_t rem_mul = static_cast<int64_t>(static_cast<uint64_t>(rem) * static_cast<uint64_t>(r10_min));
    const int64_t q2      = div_100000_magic(rem_mul);
    return static_cast<int64_t>(static_cast<uint64_t>(q2) + static_cast<uint64_t>(c1));
}

int64_t s8a_fixed_mul_100000_fast(int64_t entry_scale, int64_t parent_scale) noexcept {
    if (parent_scale == s8a_rva::kFixedScaleUnit) {
        return entry_scale;
    }
    if (entry_scale == s8a_rva::kFixedScaleUnit) {
        return parent_scale;
    }
    if (parent_scale == 0LL || entry_scale == 0LL) {
        return 0LL;
    }
    return s8a_fixed_mul_100000_ref(entry_scale, parent_scale);
}

uint32_t s8a_combine_dirty_cat_mask(uint32_t dst_cat, uint32_t src_or_cat, uint32_t inc_mask) noexcept {
    // Exact mirror of 0x0074dee4..0x0074df0b:
    //   ecx = dst_cat;
    //   if (src_or_cat != ~0u) ecx = (ecx == ~0u) ? src_or_cat : (ecx & src_or_cat);
    //   if (ecx != ~0u) esi = (inc_mask == ~0u) ? ecx : (ecx & inc_mask);
    uint32_t ecx = dst_cat;
    if (src_or_cat != 0xFFFFFFFFu) {
        if (ecx == 0xFFFFFFFFu) {
            ecx = src_or_cat;
        } else {
            ecx &= src_or_cat;
        }
    }
    uint32_t esi = inc_mask;
    if (ecx != 0xFFFFFFFFu) {
        esi = (inc_mask == 0xFFFFFFFFu) ? ecx : (ecx & inc_mask);
    }
    return esi;
}

uint32_t s8a_scan_mod_cat_mask(const int32_t* ids, int32_t count, const uint8_t* defs_base) noexcept {
    if (!ids || count <= 0 || !defs_base) {
        return 0u;
    }
    uint32_t acc = 0u;
    for (int32_t i = 0; i < count; ++i) {
        const int64_t id = static_cast<int64_t>(ids[i]);
        const uint8_t* def = defs_base + static_cast<intptr_t>(id * static_cast<int64_t>(s8a_rva::kModDefStride));
        acc |= *reinterpret_cast<const uint32_t*>(def + s8a_rva::kModDefCatMaskOff);
    }
    return acc;
}

// ============================================================================
// Stage 8A Detour Handlers
// ============================================================================

void __fastcall s8a_detour_rebuild_popgroup_mod(void* pg_ptr, void* node_ptr) {
    S8aThreadStats* const st = get_s8a_stats();
    ++st->rebuild_calls;

    if (!g_s8a.lazy_active || !pg_ptr || !node_ptr || !g_elided_slots) {
        ++st->rebuild_passthrough;
        g_s8a.orig_rebuild_popgroup_mod(pg_ptr, node_ptr);
        return;
    }

    if (st->in_materialize != 0u) {
        ++st->rebuild_in_materialize;
        g_s8a.orig_rebuild_popgroup_mod(pg_ptr, node_ptr);
        return;
    }

    auto* const pg   = static_cast<uint8_t*>(pg_ptr);
    auto* const node = static_cast<uint8_t*>(node_ptr);
    if (node != (pg + s8a_rva::kPopGroupModNodeOff)) {
        ++st->rebuild_passthrough;
        g_s8a.orig_rebuild_popgroup_mod(pg_ptr, node_ptr);
        return;
    }

    if (((*reinterpret_cast<const uint8_t*>(pg + s8a_rva::kPopGroupFlagsOff)) & 1u) != 0u) {
        ++st->rebuild_passthrough;
        g_s8a.orig_rebuild_popgroup_mod(pg_ptr, node_ptr);
        return;
    }

    uint8_t* const mod = node + s8a_rva::kModNodeModOff;
    const int32_t saved_track = *reinterpret_cast<const int32_t*>(mod + s8a_rva::kModTrackDepthOff);
    if (saved_track <= 0) {
        ++st->rebuild_passthrough;
        g_s8a.orig_rebuild_popgroup_mod(pg_ptr, node_ptr);
        return;
    }

    const uint32_t pg_handle = *reinterpret_cast<const uint32_t*>(pg + s8a_rva::kPopGroupHandleOff);
    const uint32_t slot_idx  = pg_handle & 0x00FFFFFFu;
    if (!ensure_elided_slot_committed(slot_idx)) {
        ++st->rebuild_passthrough;
        g_s8a.orig_rebuild_popgroup_mod(pg_ptr, node_ptr);
        return;
    }

    // Register `mod_addr -> slot_idx` and publish `g_elided_slots[slot_idx] = tag`
    // BEFORE clearing/rebuilding (while caller holds node's exclusive SRWLOCK in
    // concurrent paths) so any concurrent tooltip reader blocks on node's SRWLOCK
    // instead of observing a mid-rebuild modifier as already materialized.
    const uint64_t tag = kElidedFlagBit | static_cast<uint64_t>(pg_handle);
    mod_map_upsert(reinterpret_cast<uintptr_t>(mod), slot_idx);
    g_elided_slots[slot_idx].store(tag, std::memory_order_release);

    // If caller did not already clear existing m_Children (e.g. direct call outside
    // EnsureUpdated / CModifierNodeManager), clear once before running with track=0.
    if (*reinterpret_cast<const int32_t*>(mod + s8a_rva::kModChildrenSizeOff) > 0) {
        invoke_clear_mod(mod, node + s8a_rva::kModNodeFreelistOff);
    }

    *reinterpret_cast<int32_t*>(mod + s8a_rva::kModTrackDepthOff) = 0;
    g_s8a.orig_rebuild_popgroup_mod(pg_ptr, node_ptr);
    *reinterpret_cast<int32_t*>(mod + s8a_rva::kModTrackDepthOff) = saved_track;

    ++st->rebuild_elided;

    // Optional live shadow parity check (`MTS_S8_DAILY_VERIFY=1` / `MTS_S8A_POPMOD_VERIFY=1`):
    // Verifies 100% of calls on small pools (<= 2048, e.g. unit tests) and 1-in-64 sampled
    // calls on large late-game pools so 90-day live verify runs stay fast.
    if (g_s8a.verify_enabled && st->in_shadow_verify == 0u) {
        uint8_t* const pool = resolve_popgroup_pool();
        const uint32_t pool_cap = pool ? *reinterpret_cast<const uint32_t*>(pool + s8a_rva::kPoolCapacityOff) : 0u;
        const bool do_sample = (pool_cap <= 2048u) || ((st->rebuild_elided & 63ULL) == 1ULL);
        if (do_sample) {
            st->in_shadow_verify = 1u;
            ModSimSnapshot elided_sim{};
            if (elided_sim.capture(mod)) {
                ++st->verify_checks;
                const int32_t elided_children = *reinterpret_cast<const int32_t*>(mod + s8a_rva::kModChildrenSizeOff);
                invoke_clear_mod(mod, node + s8a_rva::kModNodeFreelistOff);
                *reinterpret_cast<int32_t*>(mod + s8a_rva::kModTrackDepthOff) = saved_track;
                g_s8a.orig_rebuild_popgroup_mod(pg_ptr, node_ptr);

                if (elided_children != 0 || !elided_sim.equals(mod)) {
                    ++st->verify_mismatches;
                    if (g_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                        s8a_logf("OPT_S8A_POPMOD_LAZY VERIFY MISMATCH [S8A1 0x00740700]: handle=0x%08x elided_ch=%d",
                                 pg_handle, elided_children);
                    }
                }

                // Re-establish clean elided state (`m_Children` empty, `[mod + 0xa8] == saved_track`)
                invoke_clear_mod(mod, node + s8a_rva::kModNodeFreelistOff);
                *reinterpret_cast<int32_t*>(mod + s8a_rva::kModTrackDepthOff) = 0;
                g_s8a.orig_rebuild_popgroup_mod(pg_ptr, node_ptr);
                *reinterpret_cast<int32_t*>(mod + s8a_rva::kModTrackDepthOff) = saved_track;
            }
            st->in_shadow_verify = 0u;
        }
    }

    g_elided_slots[slot_idx].store(tag, std::memory_order_release);
}

uintptr_t __fastcall s8a_detour_mod_get_tooltip(const void* mod, void* out_str, const void* fmt_opts) {
    maybe_materialize_for_tooltip(mod);
    return g_s8a.orig_mod_get_tooltip(mod, out_str, fmt_opts);
}

uintptr_t __fastcall s8a_detour_mod_single_breakdown(
    const void* mod, void* out_str, int32_t mod_id, const void* ctx,
    uintptr_t a5, uintptr_t a6, uintptr_t a7)
{
    maybe_materialize_for_tooltip(mod);
    return g_s8a.orig_mod_single_breakdown(mod, out_str, mod_id, ctx, a5, a6, a7);
}

uintptr_t __fastcall s8a_detour_mod_entry_breakdown(
    const void* mod, void* out_str, int32_t mod_id, int32_t scale,
    uintptr_t a5, uintptr_t a6)
{
    maybe_materialize_for_tooltip(mod);
    return g_s8a.orig_mod_entry_breakdown(mod, out_str, mod_id, scale, a5, a6);
}

uintptr_t __fastcall s8a_detour_mod_filtered_breakdown(
    const void* mod, int32_t mod_id, void* out_str, int64_t scale,
    uintptr_t a5, uintptr_t a6, uintptr_t a7)
{
    maybe_materialize_for_tooltip(mod);
    return g_s8a.orig_mod_filtered_breakdown(mod, mod_id, out_str, scale, a5, a6, a7);
}

uintptr_t __fastcall s8a_detour_econ_tooltip_mult(
    void* a1, void* a2, uintptr_t a3, const void* mod,
    uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8)
{
    maybe_materialize_for_tooltip(mod);
    return g_s8a.orig_econ_tooltip_mult(a1, a2, a3, mod, a5, a6, a7, a8);
}

uintptr_t __fastcall s8a_detour_econ_tooltip_add2(
    void* a1, void* a2, void* a3, uintptr_t a4, const void* mod,
    uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9)
{
    maybe_materialize_for_tooltip(mod);
    return g_s8a.orig_econ_tooltip_add2(a1, a2, a3, a4, mod, a6, a7, a8, a9);
}

uintptr_t __fastcall s8a_detour_econ_tooltip_add1(
    void* a1, void* a2, void* a3, uintptr_t a4, const void* mod,
    uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9)
{
    maybe_materialize_for_tooltip(mod);
    return g_s8a.orig_econ_tooltip_add1(a1, a2, a3, a4, mod, a6, a7, a8, a9);
}

// S8A9: CModifierNode::AddStaticModifier (0x0074de30)
void __fastcall s8a_detour_add_static_mod_node(
    void*       dst_ptr,
    const void* src_static_ptr,
    int64_t     scale,
    uint32_t    inc_mask)
{
    if (!g_s8a.addnode_active || !dst_ptr || !src_static_ptr ||
        !g_s8a.fn_mod_add_mod || !g_s8a.fn_mod_mark_dirty)
    {
        g_s8a.orig_add_static_mod_node(dst_ptr, src_static_ptr, scale, inc_mask);
        return;
    }

    const uint8_t* const mgr = resolve_mod_node_mgr();
    if (!mgr) {
        g_s8a.orig_add_static_mod_node(dst_ptr, src_static_ptr, scale, inc_mask);
        return;
    }

    auto* const       dst = static_cast<uint8_t*>(dst_ptr);
    const auto* const src = static_cast<const uint8_t*>(src_static_ptr);

    const uint8_t track_dirty = mgr[s8a_rva::kModMgrTrackDirtyOff];
    const bool dst_is_leaf =
        (*reinterpret_cast<const volatile uint32_t*>(dst + s8a_rva::kModNodeChildCountOff) == 0u) &&
        (*reinterpret_cast<const volatile uint32_t*>(dst + s8a_rva::kModNodeChildLockOff) == 0u);

    const uint8_t* defs = nullptr;
    if (track_dirty != 0u && (!dst_is_leaf || g_s8a.verify_enabled)) {
        defs = resolve_mod_defs_base();
        if (!defs) {
            g_s8a.orig_add_static_mod_node(dst_ptr, src_static_ptr, scale, inc_mask);
            return;
        }
    }

    S8aThreadStats* const st = get_s8a_stats();
    ++st->add_static_calls;

    uint32_t src_or_cat = 0xFFFFFFFFu;
    if (track_dirty == 0u) {
        ++st->add_static_zero_dirty_skips;
    } else if (dst_is_leaf) {
        ++st->add_static_leaf_skips;
        if (g_s8a.verify_enabled && defs) {
            ++st->verify_checks;
            // Confirm leaf invariant holds (`child_count == 0 && child_lock == 0`)
            if (*reinterpret_cast<const volatile uint32_t*>(dst + s8a_rva::kModNodeChildCountOff) != 0u) {
                ++st->verify_mismatches;
            }
        }
    } else {
        const int32_t* const ids   = *reinterpret_cast<const int32_t* const*>(src + s8a_rva::kStaticModIdsDataOff);
        const int32_t        count = *reinterpret_cast<const int32_t*>(src + s8a_rva::kStaticModIdsSizeOff);
        src_or_cat = s8a_scan_mod_cat_mask(ids, count, defs);
    }

    // Exact 0x0074deb1..0x0074ded5:
    //   CModifier::AddModifier(dst + 0x50, src + 0x78, dst + 0x150, scale, inc_mask, 0, nullptr)
    g_s8a.fn_mod_add_mod(
        dst + s8a_rva::kModNodeModOff,
        src + s8a_rva::kStaticModEmbeddedModOff,
        dst + s8a_rva::kModNodeFreelistOff,
        scale,
        inc_mask,
        0u,
        nullptr);

    if (track_dirty != 0u && !dst_is_leaf) {
        const uint32_t dst_cat   = *reinterpret_cast<const uint32_t*>(dst + s8a_rva::kModNodeCatMaskOff);
        const uint32_t mark_mask = s8a_combine_dirty_cat_mask(dst_cat, src_or_cat, inc_mask);
        if (g_s8a.verify_enabled) {
            ++st->verify_checks;
            // Reference formula from 0x0074dee4..0x0074df0b
            uint32_t ref_ecx = dst_cat;
            if (src_or_cat != 0xFFFFFFFFu) {
                ref_ecx = (ref_ecx == 0xFFFFFFFFu) ? src_or_cat : (ref_ecx & src_or_cat);
            }
            const uint32_t ref_mask = (ref_ecx == 0xFFFFFFFFu)
                                          ? inc_mask
                                          : ((inc_mask == 0xFFFFFFFFu) ? ref_ecx : (ref_ecx & inc_mask));
            if (mark_mask != ref_mask) {
                ++st->verify_mismatches;
            }
        }
        // 0x002d2d30 starts with `test edx, edx; je ret`, so `mark_mask == 0` is a verified no-op
        if (mark_mask != 0u) {
            ++st->add_static_mark_dirty_calls;
            g_s8a.fn_mod_mark_dirty(dst_ptr, mark_mask);
        }
    }
}

// S8A10: CModifier::AddScaledChildEntry (0x006ee240)
void __fastcall s8a_detour_add_scaled_child_entry(
    void*       dst_mod_ptr,
    const void* child_entry_ptr,
    void*       freelist_ptr,
    int64_t     parent_scale,
    uint32_t    inc_mask)
{
    if (!g_s8a.addnode_active || !dst_mod_ptr || !child_entry_ptr || !g_s8a.fn_mod_add_mod) {
        g_s8a.orig_add_scaled_child_entry(dst_mod_ptr, child_entry_ptr, freelist_ptr, parent_scale, inc_mask);
        return;
    }

    S8aThreadStats* const st = get_s8a_stats();
    ++st->add_scaled_calls;

    const auto* const entry = static_cast<const uint8_t*>(child_entry_ptr);
    const uint32_t entry_mask = *reinterpret_cast<const uint32_t*>(entry + 0x18u);
    const uint32_t eff_mask   = entry_mask & inc_mask;

    // In 0x002ca070 (AddModifier), `r14d = [dst + 0xac] & eff_mask`; when `eff_mask == 0`,
    // `r14d == 0`, no entries match (`r15b == 0`), and 0x002ca13e exits without touching
    // m_Ids, m_Vals, or m_Children.
    if (eff_mask == 0u) {
        ++st->add_scaled_zero_mask_skips;
        return;
    }

    const void* const src_mod     = *reinterpret_cast<const void* const*>(entry + 0x00u);
    const int64_t     entry_scale = *reinterpret_cast<const int64_t*>(entry + 0x08u);
    const uint8_t     has_label   = *reinterpret_cast<const uint8_t*>(entry + 0x1cu);
    const void* const label_ptr   = (has_label != 0u) ? static_cast<const void*>(entry + 0x10u) : nullptr;

    int64_t combined_scale = 0LL;
    if (parent_scale == s8a_rva::kFixedScaleUnit) {
        ++st->add_scaled_unit_scale_hits;
        combined_scale = entry_scale;
    } else if (entry_scale == s8a_rva::kFixedScaleUnit) {
        ++st->add_scaled_unit_scale_hits;
        combined_scale = parent_scale;
    } else if (parent_scale == 0LL || entry_scale == 0LL) {
        ++st->add_scaled_zero_scale_hits;
        combined_scale = 0LL;
    } else {
        ++st->add_scaled_full_mul_calls;
        combined_scale = s8a_fixed_mul_100000_ref(entry_scale, parent_scale);
    }

    if (g_s8a.verify_enabled) {
        ++st->verify_checks;
        const int64_t ref_scale = s8a_fixed_mul_100000_ref(entry_scale, parent_scale);
        if (combined_scale != ref_scale) {
            ++st->verify_mismatches;
            if (g_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s8a_logf("OPT_S8A_POPMOD_LAZY VERIFY MISMATCH [S8A10 Scale]: fast=%lld ref=%lld",
                         static_cast<long long>(combined_scale),
                         static_cast<long long>(ref_scale));
            }
            combined_scale = ref_scale;
        }
    }

    g_s8a.fn_mod_add_mod(dst_mod_ptr, src_mod, freelist_ptr, combined_scale, eff_mask, 0u, label_ptr);
}

// ============================================================================
// Telemetry Aggregation & JSON Serialization
// ============================================================================

S8aPopModLazyStatsSnapshot get_s8a_popmod_lazy_stats() noexcept {
    S8aPopModLazyStatsSnapshot s{};
    s.enabled        = g_s8a.enabled;
    s.installed      = g_s8a.installed;
    s.lazy_active    = g_s8a.lazy_active;
    s.addnode_active = g_s8a.addnode_active;
    s.verify_enabled = g_s8a.verify_enabled;
    s.fast_teb_tls   = g_s8a_fast_teb_tls;
    s.hooks_ok       = g_s8a.hooks_ok;
    s.hooks_failed   = g_s8a.hooks_failed;

    auto accumulate = [&](const S8aThreadStats& t) noexcept {
        s.rebuild_calls                += t.rebuild_calls;
        s.rebuild_elided               += t.rebuild_elided;
        s.rebuild_in_materialize       += t.rebuild_in_materialize;
        s.rebuild_passthrough          += t.rebuild_passthrough;

        s.tooltip_queries              += t.tooltip_queries;
        s.tooltip_non_popgroup         += t.tooltip_non_popgroup;
        s.tooltip_already_materialized += t.tooltip_already_materialized;
        s.tooltip_materialized         += t.tooltip_materialized;
        s.tooltip_sim_restored         += t.tooltip_sim_restored;

        s.add_static_calls             += t.add_static_calls;
        s.add_static_leaf_skips        += t.add_static_leaf_skips;
        s.add_static_zero_dirty_skips  += t.add_static_zero_dirty_skips;
        s.add_static_mark_dirty_calls  += t.add_static_mark_dirty_calls;

        s.add_scaled_calls             += t.add_scaled_calls;
        s.add_scaled_zero_mask_skips   += t.add_scaled_zero_mask_skips;
        s.add_scaled_unit_scale_hits   += t.add_scaled_unit_scale_hits;
        s.add_scaled_zero_scale_hits   += t.add_scaled_zero_scale_hits;
        s.add_scaled_full_mul_calls    += t.add_scaled_full_mul_calls;

        s.verify_checks                += t.verify_checks;
        s.verify_mismatches            += t.verify_mismatches;
    };

    accumulate(g_s8a_fallback_stats);
    const S8aThreadStats* cur = g_s8a_stats_head.load(std::memory_order_acquire);
    while (cur) {
        accumulate(*cur);
        cur = cur->next;
    }
    return s;
}

size_t get_s8a_popmod_lazy_verify_table(const S8aPopModLazyVerifyEntry** out_entries) {
    if (out_entries) {
        *out_entries = kS8aPopModLazyVerifyTable;
    }
    return sizeof(kS8aPopModLazyVerifyTable) / sizeof(kS8aPopModLazyVerifyTable[0]);
}

// ============================================================================
// Stage 8A Lifecycle Entry Points
// ============================================================================

OptModuleResult init_s8a_popmod_lazy(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s8a_popmod_lazy";

    const bool sub_enabled = mts_env_bool(L"MTS_OPT_S8A_POPMOD_LAZY", true);
    if (!sub_enabled) {
        g_s8a.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S8A_POPMOD_LAZY=0)");
        return res;
    }

    if (ctx.exe_base == 0u) {
        g_s8a.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "skipped (exe_base=0)");
        return res;
    }

    ensure_tls_initialized();

    g_s8a = S8aRuntimeState{};
    g_s8a.enabled         = true;
    g_s8a.exe_base        = ctx.exe_base;
    g_s8a.log_fn          = ctx.log_fn;
    g_s8a.main_thread_id  = GetCurrentThreadId();
    g_s8a.enable_lazy_cfg = mts_env_bool(L"MTS_OPT_S8A_LAZY_PROVENANCE", true);
    g_s8a.enable_addnode  = mts_env_bool(L"MTS_OPT_S8A_ADDNODE", true);
    g_s8a.verify_enabled  = mts_env_bool(L"MTS_S8_DAILY_VERIFY", false) ||
                            mts_env_bool(L"MTS_S8A_POPMOD_VERIFY", false);

    const uintptr_t base = ctx.exe_base;
    g_s8a.fn_mod_add_mod    = reinterpret_cast<ModAddModifierFn>(base + s8a_rva::kS8aModAddModifier);
    g_s8a.fn_mod_mark_dirty = reinterpret_cast<ModNodeMarkDirtyFn>(base + s8a_rva::kS8aModNodeMarkDirty);

    g_s8a.hooks_ok     = 0u;
    g_s8a.hooks_failed = 0u;
    const HookTxMark tx = mts_hook_tx_begin();

    auto install_detour_idx = [&](size_t idx, void* detour_fn, void** out_orig) -> bool {
        const S8aPopModLazyVerifyEntry& e = kS8aPopModLazyVerifyTable[idx];
        if (mts_install_detour(e.name, base + e.rva, detour_fn, out_orig, e.expected_bytes, e.expected_len)) {
            ++g_s8a.hooks_ok;
            return true;
        }
        ++g_s8a.hooks_failed;
        return false;
    };

    // 1. Lazy UI tooltip provenance (S8A1..S8A8):
    //    Install all 7 tooltip/provenance reader detours (S8A2..S8A8) FIRST, and
    //    ONLY install S8A1 (0x00740700) and enable elision if ALL 7 readers succeed!
    if (g_s8a.enable_lazy_cfg) {
        if (init_lazy_tables()) {
            clear_lazy_tables();
            bool all_readers_ok = true;
            all_readers_ok = install_detour_idx(
                1u, reinterpret_cast<void*>(&s8a_detour_mod_get_tooltip),
                reinterpret_cast<void**>(&g_s8a.orig_mod_get_tooltip)) && all_readers_ok;
            all_readers_ok = install_detour_idx(
                2u, reinterpret_cast<void*>(&s8a_detour_mod_single_breakdown),
                reinterpret_cast<void**>(&g_s8a.orig_mod_single_breakdown)) && all_readers_ok;
            all_readers_ok = install_detour_idx(
                3u, reinterpret_cast<void*>(&s8a_detour_mod_entry_breakdown),
                reinterpret_cast<void**>(&g_s8a.orig_mod_entry_breakdown)) && all_readers_ok;
            all_readers_ok = install_detour_idx(
                4u, reinterpret_cast<void*>(&s8a_detour_mod_filtered_breakdown),
                reinterpret_cast<void**>(&g_s8a.orig_mod_filtered_breakdown)) && all_readers_ok;
            all_readers_ok = install_detour_idx(
                5u, reinterpret_cast<void*>(&s8a_detour_econ_tooltip_mult),
                reinterpret_cast<void**>(&g_s8a.orig_econ_tooltip_mult)) && all_readers_ok;
            all_readers_ok = install_detour_idx(
                6u, reinterpret_cast<void*>(&s8a_detour_econ_tooltip_add2),
                reinterpret_cast<void**>(&g_s8a.orig_econ_tooltip_add2)) && all_readers_ok;
            all_readers_ok = install_detour_idx(
                7u, reinterpret_cast<void*>(&s8a_detour_econ_tooltip_add1),
                reinterpret_cast<void**>(&g_s8a.orig_econ_tooltip_add1)) && all_readers_ok;

            if (all_readers_ok) {
                if (install_detour_idx(
                        0u, reinterpret_cast<void*>(&s8a_detour_rebuild_popgroup_mod),
                        reinterpret_cast<void**>(&g_s8a.orig_rebuild_popgroup_mod)))
                {
                    g_s8a.lazy_active = true;
                }
            } else {
                s8a_logf("OPT_S8A_POPMOD_LAZY: reader detour failed; keeping S8A1 provenance elision inactive");
            }
        } else {
            ++g_s8a.hooks_failed;
            s8a_logf("OPT_S8A_POPMOD_LAZY: VirtualAlloc failed for lazy elision tables");
        }
    }

    // 2. Leaf-destination AddStaticModNode (S8A9 0x0074de30) & AddScaledChildEntry (S8A10 0x006ee240)
    if (g_s8a.enable_addnode) {
        const bool ok9 = install_detour_idx(
            8u, reinterpret_cast<void*>(&s8a_detour_add_static_mod_node),
            reinterpret_cast<void**>(&g_s8a.orig_add_static_mod_node));
        const bool ok10 = install_detour_idx(
            9u, reinterpret_cast<void*>(&s8a_detour_add_scaled_child_entry),
            reinterpret_cast<void**>(&g_s8a.orig_add_scaled_child_entry));
        g_s8a.addnode_active = (ok9 || ok10);
    }

    if (g_s8a.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s8a.orig_rebuild_popgroup_mod  = nullptr;
        g_s8a.orig_mod_get_tooltip       = nullptr;
        g_s8a.orig_mod_single_breakdown  = nullptr;
        g_s8a.orig_mod_entry_breakdown   = nullptr;
        g_s8a.orig_mod_filtered_breakdown= nullptr;
        g_s8a.orig_econ_tooltip_mult     = nullptr;
        g_s8a.orig_econ_tooltip_add2     = nullptr;
        g_s8a.orig_econ_tooltip_add1     = nullptr;
        g_s8a.orig_add_static_mod_node   = nullptr;
        g_s8a.orig_add_scaled_child_entry= nullptr;
        g_s8a.lazy_active                = false;
        g_s8a.addnode_active             = false;
        free_lazy_tables();
        g_s8a.hooks_ok                   = 0u;
    }

    g_s8a.installed  = (g_s8a.hooks_ok > 0u && g_s8a.hooks_failed == 0u);
    res.enabled      = g_s8a.enabled;
    res.installed    = g_s8a.installed;
    res.hooks_ok     = g_s8a.hooks_ok;
    res.hooks_failed = g_s8a.hooks_failed;

    std::snprintf(
        res.summary, sizeof(res.summary),
        "lazy=%d addnode=%d verify=%d teb_tls=%d hooks=%u/%u",
        g_s8a.lazy_active ? 1 : 0,
        g_s8a.addnode_active ? 1 : 0,
        g_s8a.verify_enabled ? 1 : 0,
        g_s8a_fast_teb_tls ? 1 : 0,
        g_s8a.hooks_ok,
        g_s8a.hooks_ok + g_s8a.hooks_failed);

    return res;
}

void shutdown_s8a_popmod_lazy(bool process_terminating) {
    g_s8a.lazy_active    = false;
    g_s8a.addnode_active = false;
    g_s8a.installed      = false;
    if (!process_terminating) {
        free_lazy_tables();
        S8aThreadStats* cur = g_s8a_stats_head.exchange(nullptr, std::memory_order_acq_rel);
        while (cur) {
            S8aThreadStats* const nxt = cur->next;
            _aligned_free(cur);
            cur = nxt;
        }
        if (g_s8a_tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_s8a_tls_idx);
            g_s8a_tls_idx      = TLS_OUT_OF_INDEXES;
            g_s8a_fast_teb_tls = false;
        }
    }
}

void append_s8a_popmod_lazy_json(char* buf, size_t buf_cap, size_t* pos) {
    const S8aPopModLazyStatsSnapshot s = get_s8a_popmod_lazy_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\n"
        "        \"enabled\": %s,\n"
        "        \"installed\": %s,\n"
        "        \"lazy_active\": %s,\n"
        "        \"addnode_active\": %s,\n"
        "        \"verify_enabled\": %s,\n"
        "        \"fast_teb_tls\": %s,\n"
        "        \"hooks_ok\": %u,\n"
        "        \"hooks_failed\": %u,\n"
        "        \"rebuild_calls\": %llu,\n"
        "        \"rebuild_elided\": %llu,\n"
        "        \"rebuild_in_materialize\": %llu,\n"
        "        \"rebuild_passthrough\": %llu,\n"
        "        \"tooltip_queries\": %llu,\n"
        "        \"tooltip_non_popgroup\": %llu,\n"
        "        \"tooltip_already_materialized\": %llu,\n"
        "        \"tooltip_materialized\": %llu,\n"
        "        \"tooltip_sim_restored\": %llu,\n"
        "        \"add_static_calls\": %llu,\n"
        "        \"add_static_leaf_skips\": %llu,\n"
        "        \"add_static_zero_dirty_skips\": %llu,\n"
        "        \"add_static_mark_dirty_calls\": %llu,\n"
        "        \"add_scaled_calls\": %llu,\n"
        "        \"add_scaled_zero_mask_skips\": %llu,\n"
        "        \"add_scaled_unit_scale_hits\": %llu,\n"
        "        \"add_scaled_zero_scale_hits\": %llu,\n"
        "        \"add_scaled_full_mul_calls\": %llu,\n"
        "        \"verify_checks\": %llu,\n"
        "        \"verify_mismatches\": %llu\n"
        "      }",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.lazy_active ? "true" : "false",
        s.addnode_active ? "true" : "false",
        s.verify_enabled ? "true" : "false",
        s.fast_teb_tls ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        static_cast<unsigned long long>(s.rebuild_calls),
        static_cast<unsigned long long>(s.rebuild_elided),
        static_cast<unsigned long long>(s.rebuild_in_materialize),
        static_cast<unsigned long long>(s.rebuild_passthrough),
        static_cast<unsigned long long>(s.tooltip_queries),
        static_cast<unsigned long long>(s.tooltip_non_popgroup),
        static_cast<unsigned long long>(s.tooltip_already_materialized),
        static_cast<unsigned long long>(s.tooltip_materialized),
        static_cast<unsigned long long>(s.tooltip_sim_restored),
        static_cast<unsigned long long>(s.add_static_calls),
        static_cast<unsigned long long>(s.add_static_leaf_skips),
        static_cast<unsigned long long>(s.add_static_zero_dirty_skips),
        static_cast<unsigned long long>(s.add_static_mark_dirty_calls),
        static_cast<unsigned long long>(s.add_scaled_calls),
        static_cast<unsigned long long>(s.add_scaled_zero_mask_skips),
        static_cast<unsigned long long>(s.add_scaled_unit_scale_hits),
        static_cast<unsigned long long>(s.add_scaled_zero_scale_hits),
        static_cast<unsigned long long>(s.add_scaled_full_mul_calls),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

// ============================================================================
// Hermetic Unit-Test Harness Configuration
// ============================================================================

bool s8a_configure_test_harness(const S8aTestHarnessConfig& cfg) noexcept {
    ensure_tls_initialized();
    if (!init_lazy_tables()) {
        return false;
    }
    clear_lazy_tables();
    zero_all_thread_stats();
    g_verify_logs_emitted.store(0u, std::memory_order_relaxed);

    g_s8a = S8aRuntimeState{};
    g_s8a.enabled          = true;
    g_s8a.installed        = true;
    g_s8a.test_mode        = true;
    g_s8a.lazy_active      = cfg.lazy_active;
    g_s8a.addnode_active   = cfg.addnode_active;
    g_s8a.verify_enabled   = cfg.verify_enabled;
    g_s8a.main_thread_id   = (cfg.main_thread_id != 0u) ? cfg.main_thread_id : GetCurrentThreadId();
    g_s8a.hooks_ok         = (cfg.lazy_active ? 8u : 0u) + (cfg.addnode_active ? 2u : 0u);

    g_s8a.test_popgroup_pool = cfg.popgroup_pool;
    g_s8a.test_popgroup_null = cfg.popgroup_null;
    g_s8a.test_mod_node_mgr  = cfg.mod_node_mgr;
    g_s8a.test_mod_defs_base = cfg.mod_defs_base;
    g_s8a.test_clear_mod_fn  = cfg.fn_clear_mod;

    g_s8a.fn_mod_add_mod    = cfg.fn_mod_add_mod;
    g_s8a.fn_mod_mark_dirty = cfg.fn_mod_mark_dirty;

    g_s8a.orig_rebuild_popgroup_mod   = cfg.orig_rebuild_popgroup_mod;
    g_s8a.orig_mod_get_tooltip        = cfg.orig_mod_get_tooltip;
    g_s8a.orig_mod_single_breakdown   = cfg.orig_mod_single_breakdown;
    g_s8a.orig_mod_entry_breakdown    = cfg.orig_mod_entry_breakdown;
    g_s8a.orig_mod_filtered_breakdown = cfg.orig_mod_filtered_breakdown;
    g_s8a.orig_econ_tooltip_mult      = cfg.orig_econ_tooltip_mult;
    g_s8a.orig_econ_tooltip_add2      = cfg.orig_econ_tooltip_add2;
    g_s8a.orig_econ_tooltip_add1      = cfg.orig_econ_tooltip_add1;
    g_s8a.orig_add_static_mod_node    = cfg.orig_add_static_mod_node;
    g_s8a.orig_add_scaled_child_entry = cfg.orig_add_scaled_child_entry;
    return true;
}

void s8a_reset_test_harness() noexcept {
    g_s8a = S8aRuntimeState{};
    clear_lazy_tables();
    zero_all_thread_stats();
}

bool s8a_is_popgroup_handle_elided_for_test(uint32_t pg_handle) noexcept {
    if (!g_elided_slots) {
        return false;
    }
    const uint32_t slot_idx = pg_handle & 0x00FFFFFFu;
    if (slot_idx >= g_committed_slots.load(std::memory_order_acquire)) {
        return false;
    }
    const uint64_t want = kElidedFlagBit | static_cast<uint64_t>(pg_handle);
    return g_elided_slots[slot_idx].load(std::memory_order_acquire) == want;
}

} // namespace mts::s8
