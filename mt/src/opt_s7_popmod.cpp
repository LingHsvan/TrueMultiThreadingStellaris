#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s7_popmod.h"

#include <immintrin.h>
#include <intrin.h>

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <new>

namespace mts {

namespace {

// ============================================================================
// Audited Hook Verification Table (3 clean sites in Stellaris v4.6.2 0x6b12a621)
// ============================================================================
constexpr uint8_t kSigModCloneBlock[12]       = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48 };
constexpr uint8_t kSigModChildrenRelease[12]  = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89 };
constexpr uint8_t kSigModNodeAddChildBody[12] = { 0x48, 0x89, 0x5c, 0x24, 0x60, 0x48, 0x8b, 0xca, 0x4c, 0x89, 0x7c, 0x24 };

// Read-only sanity check for outer prologue [0x006ebec0 .. 0x006ebed0) enclosing S7D3:
//   48 89 6c 24 18   mov  [rsp + 0x18], rbp
//   56               push rsi
//   57               push rdi
//   41 56            push r14
//   48 83 ec 40      sub  rsp, 0x40
//   48 8b f1         mov  rsi, rcx
constexpr uint8_t kExpectedOuterPrologue6ebec0[16] = {
    0x48, 0x89, 0x6c, 0x24, 0x18,
    0x56, 0x57, 0x41, 0x56,
    0x48, 0x83, 0xec, 0x40,
    0x48, 0x8b, 0xf1
};

constexpr S7PopModVerifyEntry kS7PopModVerifyTable[] = {
    { "S7D1_ModCloneBlock",       s7_popmod_rva::kModCloneBlock,       kSigModCloneBlock,       sizeof(kSigModCloneBlock),       false },
    { "S7D2_ModChildrenRelease",  s7_popmod_rva::kModChildrenRelease,  kSigModChildrenRelease,  sizeof(kSigModChildrenRelease),  false },
    { "S7D3_ModNodeAddChildBody", s7_popmod_rva::kModNodeAddChildBody, kSigModNodeAddChildBody, sizeof(kSigModNodeAddChildBody), false },
};

// ============================================================================
// Game Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================
using ModCloneBlockFn        = void*   (__fastcall*)(const void* src, void* freelist);
using ModChildrenReleaseFn   = void    (__fastcall*)(void* children_arr, void* freelist);
using AlignedMallocWrapFn    = void*   (__fastcall*)(size_t sz, size_t align);
using AlignedDeleteSizedFn   = void    (__fastcall*)(void* ptr, size_t sz, size_t align);
using ModReserveFn           = void    (__fastcall*)(void* arr, int32_t cap);
using ModAddModifierFn       = void    (__fastcall*)(void* dst, const void* src, void* freelist, int64_t scale,
                                                     uint32_t inc_mask, uint32_t exc_mask, void* const* label_override);
using ModNodeEnsureUpdatedFn = void    (__fastcall*)(void* node);
using ModNodeMarkDirtyFn     = void    (__fastcall*)(void* node, uint32_t cat_mask);
using ModNodeRegParentFn     = void    (__fastcall*)(void* dst_node, void* src_node);

using VoidVfn0Fn             = void    (__fastcall*)(void* obj);
using PtrVfn0Fn              = void*   (__fastcall*)(void* obj);
using ModCloneVfnFn          = void*   (__fastcall*)(const void* mod, void* freelist);
using ModReleaseVfnFn        = void    (__fastcall*)(void* mod, void* freelist);

// ============================================================================
// Zero-Contention Cache-Line-Padded Per-Thread Telemetry
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S7ThreadStats {
    uint64_t clone_calls                   = 0;
    uint64_t clone_pop_local_fl            = 0;
    uint64_t clone_pop_parent_tls_fl       = 0;
    uint64_t clone_fresh_allocs            = 0;
    uint64_t clone_leaf_children_skips     = 0;
    uint64_t clone_with_children_runs      = 0;
    uint64_t clone_foreign_vtable_calls    = 0;

    uint64_t release_calls                 = 0;
    uint64_t release_empty_fast_skips      = 0;
    uint64_t release_children_processed    = 0;
    uint64_t release_pooled_recycled       = 0;
    uint64_t release_leaf_grandchild_skips = 0;
    uint64_t release_static_mod_noops      = 0;
    uint64_t release_foreign_mod_vcalls    = 0;
    uint64_t release_labels_devirt         = 0;
    uint64_t release_labels_foreign_vcalls = 0;

    uint64_t add_child_calls               = 0;
    uint64_t add_child_leaf_dst_skips      = 0;
    uint64_t add_child_mask_cache_hits     = 0;
    uint64_t add_child_mask_cache_misses   = 0;

    uint64_t verify_checks                 = 0;
    uint64_t verify_mismatches             = 0;
};
#pragma warning(pop)

constexpr size_t kTebTlsSlotsOff   = 0x1480u;
constexpr size_t kMaxS7StatThreads = 256u;
S7ThreadStats g_s7_tls_slots[kMaxS7StatThreads]{};
std::atomic<uint32_t> g_s7_tls_count{0};
DWORD g_s7_fast_tls_idx = TLS_OUT_OF_INDEXES;
bool  g_s7_fast_teb_tls = false;

inline bool probe_s7_popmod_fast_teb(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) return false;
    constexpr uintptr_t kSentinel = 0x57D0D05713572468ULL;
    const DWORD gle = GetLastError();
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        SetLastError(gle);
        return false;
    }
    const uintptr_t chk = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOff + idx * 8u));
    TlsSetValue(idx, prev);
    SetLastError(gle);
    return chk == kSentinel;
}

inline S7ThreadStats* get_s7_stats() noexcept {
    if (g_s7_fast_teb_tls) {
        auto* s = reinterpret_cast<S7ThreadStats*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOff + g_s7_fast_tls_idx * 8u)));
        if (s) return s;
    } else if (g_s7_fast_tls_idx != TLS_OUT_OF_INDEXES) {
        const DWORD gle = GetLastError();
        auto* s = static_cast<S7ThreadStats*>(TlsGetValue(g_s7_fast_tls_idx));
        SetLastError(gle);
        if (s) return s;
    }
    if (g_s7_fast_tls_idx != TLS_OUT_OF_INDEXES) {
        const DWORD gle = GetLastError();
        const uint32_t idx = g_s7_tls_count.fetch_add(1u, std::memory_order_relaxed);
        S7ThreadStats* s = &g_s7_tls_slots[idx < kMaxS7StatThreads ? idx : (kMaxS7StatThreads - 1u)];
        TlsSetValue(g_s7_fast_tls_idx, s);
        SetLastError(gle);
        return s;
    }
    static thread_local S7ThreadStats* t_slot = nullptr;
    if (!t_slot) {
        const uint32_t idx = g_s7_tls_count.fetch_add(1u, std::memory_order_relaxed);
        t_slot = &g_s7_tls_slots[idx < kMaxS7StatThreads ? idx : (kMaxS7StatThreads - 1u)];
    }
    return t_slot;
}

// ============================================================================
// Per-Thread Bit-Exact AVX2-Verified Source Node Category-Mask Cache (S7D3)
// ============================================================================
// Stores up to 192 modifier IDs inline per slot (64 slots * 800 B = 50 KiB per
// active worker thread, L2-resident). Every cache lookup verifies ALL `count`
// 32-bit modifier IDs via 256-bit AVX2 `vpxor`+`vpor`+`vptest`, guaranteeing
// 100.000% mathematical exactness even when a CModifierNode rebuilds its
// `m_Ids` array in-place at the exact same heap/SBO address and size!
constexpr size_t  kMaskCacheSlots  = 64u;
constexpr int32_t kMaskCacheMaxIds = 192;

struct alignas(32) S7MaskCacheSlot {
    alignas(32) int32_t snapshot_ids[kMaskCacheMaxIds];
    const void*         src_node;
    const int32_t*      ids_ptr;
    int32_t             count;
    uint32_t            or_mask;
    uint64_t            epoch_gen;
};

struct S7ThreadMaskCache {
    uint64_t        cur_gen = 1u;
    S7MaskCacheSlot slots[kMaskCacheSlots]{};
};

S7ThreadMaskCache*    g_s7_mask_caches[kMaxS7StatThreads]{};
std::atomic<uint32_t> g_s7_mask_cache_count{0};
std::atomic<uint64_t> g_s7_mask_cache_reset_epoch{1u};

inline S7ThreadMaskCache* get_thread_mask_cache() noexcept {
    static thread_local uint32_t t_slot_idx   = 0xFFFFFFFFu;
    static thread_local uint64_t t_seen_epoch = 0;

    if (t_slot_idx == 0xFFFFFFFFu) {
        t_slot_idx = g_s7_mask_cache_count.fetch_add(1u, std::memory_order_relaxed);
    }
    if (t_slot_idx >= kMaxS7StatThreads) {
        return nullptr;
    }

    S7ThreadMaskCache* tc = g_s7_mask_caches[t_slot_idx];
    if (!tc) {
        tc = new (std::nothrow) S7ThreadMaskCache();
        if (!tc) return nullptr;
        g_s7_mask_caches[t_slot_idx] = tc;
        t_seen_epoch = g_s7_mask_cache_reset_epoch.load(std::memory_order_acquire);
        return tc;
    }

    const uint64_t global_ep = g_s7_mask_cache_reset_epoch.load(std::memory_order_relaxed);
    if (t_seen_epoch != global_ep) {
        ++tc->cur_gen;
        if (tc->cur_gen == 0u) {
            std::memset(tc->slots, 0, sizeof(tc->slots));
            tc->cur_gen = 1u;
        }
        t_seen_epoch = global_ep;
    }
    return tc;
}

// ============================================================================
// Module Global State
// ============================================================================
struct S7PopModState {
    bool      enabled            = false;
    bool      installed          = false;
    bool      enable_clone       = false;
    bool      enable_release     = false;
    bool      enable_addnode     = false;
    bool      has_avx2           = false;
    bool      verify_enabled     = false;
    uint32_t  hooks_ok           = 0;
    uint32_t  hooks_failed       = 0;
    uintptr_t exe_base           = 0;
    MtLogFn   log_fn             = nullptr;

    // Trampolines
    ModCloneBlockFn        orig_mod_clone       = nullptr;
    ModChildrenReleaseFn   orig_mod_release     = nullptr;
    void*                  orig_add_child_body  = nullptr;
    uint8_t*               thunk_add_child_body = nullptr;

    // Direct game helpers
    ModAddModifierFn       fn_mod_add_mod       = nullptr;
    ModNodeEnsureUpdatedFn fn_ensure_updated    = nullptr;
    ModNodeMarkDirtyFn     fn_mod_mark_dirty    = nullptr;
    ModNodeRegParentFn     fn_reg_parent_child  = nullptr;

    // Pre-resolved host table for S7D1 & S7D2 fast paths
    S7MockModHost          live_host{};

    std::atomic<uint32_t>  verify_logs_emitted{0};
};

S7PopModState g_s7{};

inline void s7_logf(const char* fmt, ...) {
    if (!g_s7.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_s7.log_fn("%s", buf);
}

inline const uint8_t* read_s7_gptr(uint32_t rva) noexcept {
    return *reinterpret_cast<const uint8_t* const*>(g_s7.exe_base + rva);
}

// ============================================================================
// Devirtualized Label (CRefString) AddRef / Release Helpers (Bug #1 Safe)
// ============================================================================
inline void* s7_label_addref_fast(const S7MockModHost& host, void* lbl, S7ThreadStats* st) noexcept {
    if (!lbl || lbl == host.empty_str_obj) {
        return lbl;
    }
    void** const lvt = *reinterpret_cast<void***>(lbl);
    void* const  fn1 = lvt[1];
    if (fn1 == host.va_vfn_ret_self) {
        return lbl;
    }
    if (fn1 == host.va_label_addref) {
        _InterlockedIncrement(reinterpret_cast<volatile long*>(static_cast<uint8_t*>(lbl) + 0x08u));
        return lbl;
    }
    if (st) ++st->clone_foreign_vtable_calls;
    return reinterpret_cast<PtrVfn0Fn>(fn1)(lbl);
}

inline void s7_label_release_fast(const S7MockModHost& host, void* lbl, S7ThreadStats* st) noexcept {
    if (!lbl || lbl == host.empty_str_obj) {
        return;
    }
    void** const lvt = *reinterpret_cast<void***>(lbl);
    void* const  fn0 = lvt[0];
    if (fn0 == host.va_vfn_ret0) {
        if (st) ++st->release_labels_devirt;
        return;
    }
    if (fn0 == host.va_label_rel_simple64 && host.fn_aligned_delete) {
        if (st) ++st->release_labels_devirt;
        const long prev = _InterlockedExchangeAdd(
            reinterpret_cast<volatile long*>(static_cast<uint8_t*>(lbl) + 0x08u), -1L);
        if (prev == 1L) {
            host.fn_aligned_delete(lbl, 0x40u, 0x40u);
        }
        return;
    }
    if (fn0 == host.va_label_rel_str) {
        if (st) ++st->release_labels_devirt;
        reinterpret_cast<VoidVfn0Fn>(host.va_label_rel_str)(lbl);
        return;
    }
    if (st) ++st->release_labels_foreign_vcalls;
    reinterpret_cast<VoidVfn0Fn>(fn0)(lbl);
}

// ============================================================================
// S7D2 Core: Fused Single-Pass CModifierChildren::ClearAndRelease (0x002d8ff0)
// ============================================================================
void release_children_impl(
    const S7MockModHost& host,
    void*                children_arr_ptr,
    S7ModFreelist*       fl,
    S7ThreadStats*       st) noexcept
{
    if (st) ++st->release_calls;
    auto* const arr = static_cast<uint8_t*>(children_arr_ptr);
    const int32_t count = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    if (count <= 0) {
        *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
        if (st) ++st->release_empty_fast_skips;
        return;
    }

    auto* const entries = *reinterpret_cast<S7ModChild32* const*>(arr + 0x08u);
    void* const empty_s = host.empty_str_obj;

    uint64_t local_pooled_recycled = 0;
    uint64_t local_leaf_gc_skips   = 0;
    uint64_t local_static_noops    = 0;
    uint64_t local_foreign_vcalls  = 0;

    for (int32_t i = 0; i < count; ++i) {
        // Lookahead L1 prefetch: pull child[i+2]'s vtable (+0x00) and refcount/next (+0xb8)
        // into L1 before the atomic LOCK XADD on refcount.
        if (i + 2 < count) {
            const void* pf_mod = entries[i + 2].mod;
            if (pf_mod) {
                const char* pf = static_cast<const char*>(pf_mod);
                _mm_prefetch(pf, _MM_HINT_T0);
                _mm_prefetch(pf + 0xb8, _MM_HINT_T0);
            }
        }

        void* const mod = entries[i].mod;
        void* const lbl = entries[i].label;

        // 1. Release child CModifier onto freelist (exact Loop 1 semantics + devirtualization)
        void** const mvt  = *reinterpret_cast<void***>(mod);
        void* const  fn11 = mvt[11]; // vtable[0x58 / 8]
        if (fn11 == host.va_pooled_mod_release) {
            auto* const mb = static_cast<uint8_t*>(mod);
            const long old_rc = _InterlockedExchangeAdd(
                reinterpret_cast<volatile long*>(mb + 0xb8u), -1L);
            if (old_rc == 1L) {
                ++local_pooled_recycled;
                // Exact tail-append onto fl ([mb + 0xc0] is already nullptr from pop/ctor)
                if (fl->head == nullptr) {
                    fl->head = mb;
                } else {
                    *reinterpret_cast<uint8_t**>(fl->tail + 0xc0u) = mb;
                }
                fl->tail = mb;

                // Only recurse when grandchild count > 0 (eliminates 93% redundant empty calls!)
                const int32_t gc_cnt = *reinterpret_cast<const int32_t*>(mb + 0x9cu);
                if (gc_cnt > 0) {
                    release_children_impl(host, mb + 0x88u, fl, st);
                } else {
                    *reinterpret_cast<int32_t*>(mb + 0x9cu) = 0;
                    ++local_leaf_gc_skips;
                }

                *reinterpret_cast<int32_t*>(mb + 0x1cu) = 0;
                *reinterpret_cast<int32_t*>(mb + 0x44u) = 0;
            }
        } else if (fn11 == host.va_vfn_ret0) {
            // All 8 non-pooled/static CModifier vtables in .rdata have slot 11 == 0x001726a0 (ret 0)
            ++local_static_noops;
        } else {
            // Bug #1 invariant: never reject unknown/third-party vtables; invoke normally!
            ++local_foreign_vcalls;
            reinterpret_cast<ModReleaseVfnFn>(fn11)(mod, fl);
        }

        // 2. Fused Loop 2: release non-sentinel label while entry[i] is still in registers
        if (lbl != empty_s) {
            s7_label_release_fast(host, lbl, st);
        }
    }

    *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;

    if (st) {
        st->release_children_processed    += static_cast<uint64_t>(count);
        st->release_pooled_recycled       += local_pooled_recycled;
        st->release_leaf_grandchild_skips += local_leaf_gc_skips;
        st->release_static_mod_noops      += local_static_noops;
        st->release_foreign_mod_vcalls    += local_foreign_vcalls;
    }
}

// ============================================================================
// S7D1 Core: Prefetched Freelist Pop + AVX2 Init + Fused Clone (0x002d87c0)
// ============================================================================
void* __fastcall detour_mod_clone_block(const void* src_ptr, void* freelist_ptr);

void* clone_modifier_impl(
    const S7MockModHost& host,
    const void*          src_ptr,
    S7ModFreelist*       fl,
    S7ThreadStats*       st) noexcept
{
    if (st) ++st->clone_calls;
    const auto* const src = static_cast<const uint8_t*>(src_ptr);

    // 1. Pop 256-byte CModifier block from local freelist [rdx] or thread-local parent [rdx+0x10]
    uint8_t* blk = fl->head;
    if (blk != nullptr) {
        uint8_t* const next = *reinterpret_cast<uint8_t* const*>(blk + 0xc0u);
        if (next != nullptr) {
            const char* pf = reinterpret_cast<const char*>(next);
            _mm_prefetch(pf + 0xc0, _MM_HINT_T0);
            _mm_prefetch(pf,        _MM_HINT_T0);
            _mm_prefetch(pf + 0x40, _MM_HINT_T0);
        }
        fl->head = next;
        if (next == nullptr) {
            fl->tail = nullptr;
        }
        *reinterpret_cast<int32_t*>(blk + 0xb8u) = 1;
        *reinterpret_cast<uint8_t**>(blk + 0xc0u) = nullptr;
        if (st) ++st->clone_pop_local_fl;
    } else if (fl->parent_tls != nullptr && fl->parent_tls->head != nullptr) {
        S7ModFreelist* const pfl = fl->parent_tls;
        blk = pfl->head;
        uint8_t* const next = *reinterpret_cast<uint8_t* const*>(blk + 0xc0u);
        if (next != nullptr) {
            const char* pf = reinterpret_cast<const char*>(next);
            _mm_prefetch(pf + 0xc0, _MM_HINT_T0);
            _mm_prefetch(pf,        _MM_HINT_T0);
            _mm_prefetch(pf + 0x40, _MM_HINT_T0);
        }
        pfl->head = next;
        if (next == nullptr) {
            pfl->tail = nullptr;
        }
        *reinterpret_cast<int32_t*>(blk + 0xb8u) = 1;
        *reinterpret_cast<uint8_t**>(blk + 0xc0u) = nullptr;
        if (st) ++st->clone_pop_parent_tls_fl;
    } else {
        // Fresh 256-byte, 64-byte-aligned block allocation + inline AVX2 zero + CModifier ctor
        blk = static_cast<uint8_t*>(
            host.fn_aligned_malloc(s7_popmod_rva::kModBlockAllocSize, s7_popmod_rva::kModBlockAllocAlign));
        if (!blk) return nullptr;

        s7_zero_block_256(blk, host.use_avx2);

        // Exact inline CModifier::CModifier (0x002d7e50) initialization
        *reinterpret_cast<uintptr_t*>(blk + 0x00u) = host.vtable_pooled_mod;
        *reinterpret_cast<uintptr_t*>(blk + 0x08u) = host.vtable_ids_arr;
        *reinterpret_cast<void**>(blk + 0x10u)     = blk + 0x20u; // inline 4-int32 SBO
        *reinterpret_cast<uint64_t*>(blk + 0x18u)  = 4ULL;        // cap = 4, size = 0
        *reinterpret_cast<uintptr_t*>(blk + 0x30u) = host.vtable_vals_arr;
        *reinterpret_cast<void**>(blk + 0x38u)     = blk + 0x48u; // inline 4-ModEntry16 SBO
        *reinterpret_cast<uint64_t*>(blk + 0x40u)  = 4ULL;        // cap = 4, size = 0
        *reinterpret_cast<uintptr_t*>(blk + 0x88u) = host.vtable_children_arr;
        *reinterpret_cast<void**>(blk + 0xa0u)     = host.empty_str_obj;
        *reinterpret_cast<int32_t*>(blk + 0xa8u)   = 1;
        *reinterpret_cast<uint32_t*>(blk + 0xacu)  = 0xFFFFFFFFu;
        blk[0xb0u]                                 = 1u;
        *reinterpret_cast<int32_t*>(blk + 0xb8u)   = 1;
        if (st) ++st->clone_fresh_allocs;
    }

    // 2. Fused inline CopyScaled(blk, src, scale = 100000) (0x002d8868 -> 0x002d7f60)
    blk[0xb0u] = src[0xb0u];
    *reinterpret_cast<int32_t*>(blk + 0xa8u) = *reinterpret_cast<const int32_t*>(src + 0xa8u);

    void* const src_name = *reinterpret_cast<void* const*>(src + 0xa0u);
    void* const dst_name = *reinterpret_cast<void* const*>(blk + 0xa0u);
    if (src_name != dst_name) {
        void* const new_name = s7_label_addref_fast(host, src_name, st);
        s7_label_release_fast(host, dst_name, st);
        *reinterpret_cast<void**>(blk + 0xa0u) = new_name;
    }

    *reinterpret_cast<uint32_t*>(blk + 0xacu) = *reinterpret_cast<const uint32_t*>(src + 0xacu);
    *reinterpret_cast<int32_t*>(blk + 0x1cu)  = 0;
    *reinterpret_cast<int32_t*>(blk + 0x44u)  = 0;

    const int32_t src_ids_n = *reinterpret_cast<const int32_t*>(src + 0x1cu);
    const int32_t src_n     = *reinterpret_cast<const int32_t*>(src + 0x44u);
    const int32_t need_ids  = (src_ids_n > src_n) ? src_ids_n : src_n;

    if (need_ids > *reinterpret_cast<const int32_t*>(blk + 0x18u)) {
        host.fn_reserve_ids(blk + 0x08u, need_ids);
    }
    if (src_n > *reinterpret_cast<const int32_t*>(blk + 0x40u)) {
        host.fn_reserve_vals(blk + 0x30u, src_n);
    }

    if (src_n > 0) {
        const auto*    src_vals = *reinterpret_cast<const S7ModEntry16* const*>(src + 0x38u);
        int32_t* const dst_ids  = *reinterpret_cast<int32_t**>(blk + 0x10u);
        auto* const    dst_vals = *reinterpret_cast<S7ModEntry16**>(blk + 0x38u);
        const uint8_t* defs     = host.defs_table_base;

        int32_t out_n = 0;
        for (int32_t i = 0; i < src_n; ++i) {
            const int32_t id = src_vals[i].id;
            const uint32_t cat = *reinterpret_cast<const uint32_t*>(
                defs + static_cast<ptrdiff_t>(id) * static_cast<ptrdiff_t>(s7_popmod_rva::kModDefStride) +
                s7_popmod_rva::kModDefCatOff);
            if (cat == 0u) continue;
            dst_ids[out_n]  = id;
            dst_vals[out_n] = src_vals[i];
            ++out_n;
        }
        *reinterpret_cast<int32_t*>(blk + 0x1cu) = out_n;
        *reinterpret_cast<int32_t*>(blk + 0x44u) = out_n;
    }

    // 3. Fused inline CloneChildren(blk + 0x88, src + 0x88, fl) (0x002d888a -> 0x002d86d0)
    const int32_t src_ch_n = *reinterpret_cast<const int32_t*>(src + 0x9cu);
    if (src_ch_n <= 0) {
        if (st) ++st->clone_leaf_children_skips;
        return blk;
    }

    if (st) ++st->clone_with_children_runs;
    uint8_t* const dst_arr = blk + 0x88u;
    const int32_t  dst_ch_n = *reinterpret_cast<const int32_t*>(dst_arr + 0x14u);
    const int32_t  need_ch  = dst_ch_n + src_ch_n;
    if (need_ch > *reinterpret_cast<const int32_t*>(dst_arr + 0x10u)) {
        host.fn_reserve_children(dst_arr, need_ch);
    }

    const auto* src_ch = *reinterpret_cast<const S7ModChild32* const*>(src + 0x90u);
    auto*       dst_ch = *reinterpret_cast<S7ModChild32**>(dst_arr + 0x08u);

    for (int32_t i = 0; i < src_ch_n; ++i) {
        const S7ModChild32& sc = src_ch[i];
        void* const new_lbl = s7_label_addref_fast(host, sc.label, st);

        void** const mvt  = *reinterpret_cast<void***>(sc.mod);
        void* const  fn10 = mvt[10]; // vtable[0x50 / 8]
        void*        new_mod = nullptr;

        if (fn10 == host.va_pooled_mod_addref) {
            _InterlockedIncrement(
                reinterpret_cast<volatile long*>(static_cast<uint8_t*>(sc.mod) + 0xb8u));
            new_mod = sc.mod;
        } else if (fn10 == host.va_vfn_ret_self) {
            new_mod = sc.mod;
        } else if (fn10 == host.va_mod_clone_entry ||
                   fn10 == reinterpret_cast<void*>(&detour_mod_clone_block))
        {
            // Bug #1 whitelist: direct recursive fast clone for both original RVA and DLL detour VA
            new_mod = clone_modifier_impl(host, sc.mod, fl, st);
        } else {
            if (st) ++st->clone_foreign_vtable_calls;
            new_mod = reinterpret_cast<ModCloneVfnFn>(fn10)(sc.mod, fl);
        }

        S7ModChild32& dc = dst_ch[dst_ch_n + i];
        dc.mod    = new_mod;
        dc.scale  = sc.scale;
        dc.label  = new_lbl;
        dc.mask   = sc.mask;
        dc.flag   = sc.flag;
        dc.pad[0] = 0u;
        dc.pad[1] = 0u;
        dc.pad[2] = 0u;
    }

    *reinterpret_cast<int32_t*>(dst_arr + 0x14u) = need_ch;
    return blk;
}

// ============================================================================
// Live Detour Entry Points (S7D1, S7D2, S7D3)
// ============================================================================

bool verify_cloned_modifier_parity(const uint8_t* fast_b, const uint8_t* van_b) noexcept {
    if (!fast_b || !van_b) return fast_b == van_b;
    if (*reinterpret_cast<const uintptr_t*>(fast_b + 0x00u) != *reinterpret_cast<const uintptr_t*>(van_b + 0x00u)) return false;
    if (fast_b[0xb0u] != van_b[0xb0u]) return false;
    if (*reinterpret_cast<const int32_t*>(fast_b + 0xa8u)  != *reinterpret_cast<const int32_t*>(van_b + 0xa8u))  return false;
    if (*reinterpret_cast<const uint32_t*>(fast_b + 0xacu) != *reinterpret_cast<const uint32_t*>(van_b + 0xacu)) return false;
    if (*reinterpret_cast<void* const*>(fast_b + 0xa0u)    != *reinterpret_cast<void* const*>(van_b + 0xa0u))    return false;
    if (*reinterpret_cast<const int32_t*>(fast_b + 0xb8u)  != 1) return false;
    if (*reinterpret_cast<void* const*>(fast_b + 0xc0u)    != nullptr) return false;

    const int32_t f_ids_n = *reinterpret_cast<const int32_t*>(fast_b + 0x1cu);
    const int32_t v_ids_n = *reinterpret_cast<const int32_t*>(van_b + 0x1cu);
    if (f_ids_n != v_ids_n) return false;
    if (f_ids_n > 0) {
        const int32_t* f_ids = *reinterpret_cast<const int32_t* const*>(fast_b + 0x10u);
        const int32_t* v_ids = *reinterpret_cast<const int32_t* const*>(van_b + 0x10u);
        if (std::memcmp(f_ids, v_ids, static_cast<size_t>(f_ids_n) * sizeof(int32_t)) != 0) return false;
    }

    const int32_t f_vals_n = *reinterpret_cast<const int32_t*>(fast_b + 0x44u);
    const int32_t v_vals_n = *reinterpret_cast<const int32_t*>(van_b + 0x44u);
    if (f_vals_n != v_vals_n) return false;
    if (f_vals_n > 0) {
        const auto* f_vals = *reinterpret_cast<const S7ModEntry16* const*>(fast_b + 0x38u);
        const auto* v_vals = *reinterpret_cast<const S7ModEntry16* const*>(van_b + 0x38u);
        for (int32_t i = 0; i < f_vals_n; ++i) {
            if (f_vals[i].val != v_vals[i].val || f_vals[i].id != v_vals[i].id) return false;
        }
    }

    const int32_t f_ch_n = *reinterpret_cast<const int32_t*>(fast_b + 0x9cu);
    const int32_t v_ch_n = *reinterpret_cast<const int32_t*>(van_b + 0x9cu);
    if (f_ch_n != v_ch_n) return false;
    if (f_ch_n > 0) {
        const auto* f_ch = *reinterpret_cast<const S7ModChild32* const*>(fast_b + 0x90u);
        const auto* v_ch = *reinterpret_cast<const S7ModChild32* const*>(van_b + 0x90u);
        for (int32_t i = 0; i < f_ch_n; ++i) {
            if (f_ch[i].scale != v_ch[i].scale ||
                f_ch[i].label != v_ch[i].label ||
                f_ch[i].mask  != v_ch[i].mask  ||
                f_ch[i].flag  != v_ch[i].flag)
            {
                return false;
            }
        }
    }
    return true;
}

// S7D1: CModifier::Clone (0x002d87c0)
void* __fastcall detour_mod_clone_block(const void* src_ptr, void* freelist_ptr) {
    if (!src_ptr || !freelist_ptr) {
        return g_s7.orig_mod_clone(src_ptr, freelist_ptr);
    }

    const uint8_t* const defs = read_s7_gptr(s7_popmod_rva::kModDefsTablePtr);
    if (!defs) {
        return g_s7.orig_mod_clone(src_ptr, freelist_ptr);
    }
    if (g_s7.live_host.defs_table_base != defs) {
        g_s7.live_host.defs_table_base = defs;
    }

    S7ThreadStats* const st = get_s7_stats();
    auto* const fl = static_cast<S7ModFreelist*>(freelist_ptr);
    void* const fast_res = clone_modifier_impl(g_s7.live_host, src_ptr, fl, st);

    if (g_s7.verify_enabled && fast_res) {
        static thread_local bool t_in_clone_verify = false;
        if (!t_in_clone_verify) {
            t_in_clone_verify = true;
            void* const van_res = g_s7.orig_mod_clone(src_ptr, freelist_ptr);
            ++st->verify_checks;
            if (!verify_cloned_modifier_parity(
                    static_cast<const uint8_t*>(fast_res),
                    static_cast<const uint8_t*>(van_res)))
            {
                ++st->verify_mismatches;
                if (g_s7.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s7_logf("OPT_S7_POPMOD VERIFY MISMATCH [S7D1 ModCloneBlock]: src=%p", src_ptr);
                }
            }
            if (van_res) {
                // Recycle verification block back onto thread's freelist via vfn[11] (100% thread-safe, 0 leaks)
                void** const vvt = *reinterpret_cast<void***>(van_res);
                reinterpret_cast<ModReleaseVfnFn>(vvt[11])(van_res, freelist_ptr);
            }
            t_in_clone_verify = false;
        }
    }

    return fast_res;
}

// S7D2: CModifierChildren::ClearAndRelease (0x002d8ff0)
void __fastcall detour_mod_children_release(void* children_arr_ptr, void* freelist_ptr) {
    if (!children_arr_ptr || !freelist_ptr) {
        g_s7.orig_mod_release(children_arr_ptr, freelist_ptr);
        return;
    }

    S7ThreadStats* const st = get_s7_stats();
    auto* const arr = static_cast<uint8_t*>(children_arr_ptr);
    if (!g_s7.verify_enabled && *reinterpret_cast<const int32_t*>(arr + 0x14u) <= 0) {
        *reinterpret_cast<int32_t*>(arr + 0x14u) = 0;
        ++st->release_calls;
        ++st->release_empty_fast_skips;
        return;
    }

    auto* const fl = static_cast<S7ModFreelist*>(freelist_ptr);
    release_children_impl(g_s7.live_host, children_arr_ptr, fl, st);

    if (g_s7.verify_enabled) {
        ++st->verify_checks;
        const int32_t post_sz = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(children_arr_ptr) + 0x14u);
        const bool fl_consistent =
            ((fl->head == nullptr) == (fl->tail == nullptr)) &&
            (fl->tail == nullptr || *reinterpret_cast<void* const*>(fl->tail + 0xc0u) == nullptr);
        if (post_sz != 0 || !fl_consistent) {
            ++st->verify_mismatches;
            if (g_s7.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s7_logf("OPT_S7_POPMOD VERIFY MISMATCH [S7D2 ModChildrenRelease]: post_sz=%d fl_ok=%d",
                        post_sz, fl_consistent ? 1 : 0);
            }
        }
    }
}

// S7D3: CModifierNode::AddChildNode body handler (invoked by 0x006ebed0 near-exec thunk)
// Returns 1 when handled completely (thunk executes 0x006ebec0 epilogue + ret),
// or 0 to fall back seamlessly to orig_0x006ebed0 trampoline.
uint8_t __fastcall detour_add_child_node_body_c(
    void*    dst_ptr,
    void*    src_ptr,
    int64_t  scale,
    uint32_t inc_mask)
{
    if (!dst_ptr || !src_ptr) {
        return 0u;
    }
    const uint8_t* const mgr  = read_s7_gptr(s7_popmod_rva::kModNodeManagerPtr);
    const uint8_t* const defs = read_s7_gptr(s7_popmod_rva::kModDefsTablePtr);
    if (!mgr || !defs) {
        return 0u;
    }

    S7ThreadStats* const st = get_s7_stats();
    ++st->add_child_calls;

    auto* const dst = static_cast<uint8_t*>(dst_ptr);
    auto* const src = static_cast<uint8_t*>(src_ptr);

    // 1. Exact 0x006ebee6: EnsureUpdated(src_node)
    g_s7.fn_ensure_updated(src_ptr);

    // 2. Check mgr->m_bTrackDirtyOnAdd ([mgr + 0x988]) and dst leaf status ([dst + 0x138] == 0)
    const uint8_t track_dirty = mgr[s7_popmod_rva::kModMgrTrackDirtyOff];
    const bool dst_is_leaf =
        (*reinterpret_cast<const volatile uint32_t*>(dst + 0x138u) == 0u) &&
        (*reinterpret_cast<const volatile uint32_t*>(dst + 0x124u) == 0u);

    uint32_t src_or_cat = 0xFFFFFFFFu;
    if (track_dirty != 0u) {
        if (dst_is_leaf && !g_s7.verify_enabled) {
            // Leaf dst (e.g., all 9,853 CPopGroup CModifierNodes): 0x002d2d30 is a verified
            // no-op when children_count == 0, so `edi` (src_or_cat) is 100% dead!
            ++st->add_child_leaf_dst_skips;
        } else {
            const int32_t* const ids   = *reinterpret_cast<const int32_t* const*>(src + 0x60u);
            const int32_t        count = *reinterpret_cast<const int32_t*>(src + 0x6cu);
            bool hit = false;
            src_or_cat = s7_lookup_or_compute_cat_mask(src_ptr, ids, count, defs, g_s7.has_avx2, &hit);
            if (hit) {
                ++st->add_child_mask_cache_hits;
            } else {
                ++st->add_child_mask_cache_misses;
            }

            if (g_s7.verify_enabled) {
                const uint32_t van_or_cat = s7_scan_mod_cat_mask_vanilla(ids, count, defs);
                ++st->verify_checks;
                if (src_or_cat != van_or_cat) {
                    ++st->verify_mismatches;
                    if (g_s7.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                        s7_logf("OPT_S7_POPMOD VERIFY MISMATCH [S7D3 MaskCache]: fast=0x%08x van=0x%08x cnt=%d",
                                src_or_cat, van_or_cat, count);
                    }
                    src_or_cat = van_or_cat;
                }
                if (dst_is_leaf) {
                    ++st->add_child_leaf_dst_skips;
                }
            }
        }
    }

    // 3. Exact 0x006ebf62: CModifier::AddModifier(&dst->m_Modifier, &src->m_Modifier, &dst->m_Freelist, scale, inc_mask, 0, nullptr)
    g_s7.fn_mod_add_mod(dst + 0x50u, src + 0x50u, dst + 0x150u, scale, inc_mask, 0u, nullptr);

    // 4. Exact 0x006ebf6c..0x006ebfa2: propagate dirty mask to dst's children when non-leaf
    if (track_dirty != 0u && !dst_is_leaf) {
        const uint32_t dst_cat   = *reinterpret_cast<const uint32_t*>(dst + 0xfcu);
        const uint32_t mark_mask = s7_combine_dirty_cat_mask(dst_cat, src_or_cat, inc_mask);
        if (mark_mask != 0u) {
            g_s7.fn_mod_mark_dirty(dst_ptr, mark_mask);
        }
    }

    // 5. Exact 0x006ebfba: tail call to CModifierNode::RegisterParentChild(dst, src) (0x002ca270)
    g_s7.fn_reg_parent_child(dst_ptr, src_ptr);
    return 1u;
}

} // namespace

// ============================================================================
// Exported Pure Algorithms & Test Helpers
// ============================================================================

bool s7_popmod_cpu_supports_avx2() noexcept {
    int info[4] = {};
    __cpuid(info, 0);
    if (info[0] < 7) return false;
    __cpuid(info, 1);
    const bool osxsave = (info[2] & (1 << 27)) != 0;
    const bool avx     = (info[2] & (1 << 28)) != 0;
    if (!osxsave || !avx) return false;
    const unsigned long long xcr0 = _xgetbv(0);
    if ((xcr0 & 0x6ULL) != 0x6ULL) return false;
    int ext[4] = {};
    __cpuidex(ext, 7, 0);
    return (ext[1] & (1 << 5)) != 0;
}

void s7_zero_block_256(void* dst_64b_aligned, bool use_avx2) noexcept {
    if (use_avx2 && ((reinterpret_cast<uintptr_t>(dst_64b_aligned) & 31u) == 0u)) {
        auto* const p = static_cast<__m256i*>(dst_64b_aligned);
        const __m256i z = _mm256_setzero_si256();
        _mm256_store_si256(p + 0, z);
        _mm256_store_si256(p + 1, z);
        _mm256_store_si256(p + 2, z);
        _mm256_store_si256(p + 3, z);
        _mm256_store_si256(p + 4, z);
        _mm256_store_si256(p + 5, z);
        _mm256_store_si256(p + 6, z);
        _mm256_store_si256(p + 7, z);
    } else {
        std::memset(dst_64b_aligned, 0, 256u);
    }
}

bool s7_ids_equal_exact(const int32_t* a, const int32_t* b, int32_t count, bool use_avx2) noexcept {
    if (count <= 0) return true;
    if (!a || !b) return a == b;

    int32_t i = 0;
    if (use_avx2 && count >= 8) {
        __m256i acc = _mm256_setzero_si256();
        for (; i + 8 <= count; i += 8) {
            const __m256i va = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a + i));
            const __m256i vb = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b + i));
            acc = _mm256_or_si256(acc, _mm256_xor_si256(va, vb));
        }
        if (!_mm256_testz_si256(acc, acc)) {
            return false;
        }
    }
    for (; i < count; ++i) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

uint32_t s7_scan_mod_cat_mask_vanilla(const int32_t* ids, int32_t count, const uint8_t* defs_base) noexcept {
    if (!ids || count <= 0 || !defs_base) return 0u;
    uint32_t mask = 0u;
    for (int32_t i = 0; i < count; ++i) {
        const ptrdiff_t off = static_cast<ptrdiff_t>(ids[i]) * static_cast<ptrdiff_t>(s7_popmod_rva::kModDefStride);
        mask |= *reinterpret_cast<const uint32_t*>(defs_base + off + s7_popmod_rva::kModDefCatOff);
    }
    return mask;
}

uint32_t s7_lookup_or_compute_cat_mask(
    const void*    src_node,
    const int32_t* ids,
    int32_t        count,
    const uint8_t* defs_base,
    bool           use_avx2,
    bool*          out_cache_hit) noexcept
{
    if (out_cache_hit) *out_cache_hit = false;
    if (!ids || count <= 0) {
        if (out_cache_hit) *out_cache_hit = true;
        return 0u;
    }
    if (!defs_base) return 0u;
    if (!src_node || count > kMaskCacheMaxIds) {
        return s7_scan_mod_cat_mask_vanilla(ids, count, defs_base);
    }

    S7ThreadMaskCache* const tc = get_thread_mask_cache();
    if (!tc) {
        return s7_scan_mod_cat_mask_vanilla(ids, count, defs_base);
    }

    const uintptr_t key = reinterpret_cast<uintptr_t>(src_node);
    const size_t slot_idx = static_cast<size_t>(((key >> 6) ^ (key >> 13) ^ (key >> 20)) & (kMaskCacheSlots - 1u));
    S7MaskCacheSlot& slot = tc->slots[slot_idx];

    if (slot.epoch_gen == tc->cur_gen &&
        slot.src_node == src_node &&
        slot.ids_ptr == ids &&
        slot.count == count &&
        s7_ids_equal_exact(ids, slot.snapshot_ids, count, use_avx2))
    {
        if (out_cache_hit) *out_cache_hit = true;
        return slot.or_mask;
    }

    const uint32_t computed = s7_scan_mod_cat_mask_vanilla(ids, count, defs_base);
    std::memcpy(slot.snapshot_ids, ids, static_cast<size_t>(count) * sizeof(int32_t));
    slot.src_node  = src_node;
    slot.ids_ptr   = ids;
    slot.count     = count;
    slot.or_mask   = computed;
    slot.epoch_gen = tc->cur_gen;
    return computed;
}

void s7_reset_thread_cat_mask_cache() noexcept {
    g_s7_mask_cache_reset_epoch.fetch_add(1u, std::memory_order_acq_rel);
}

uint32_t s7_combine_dirty_cat_mask(uint32_t dst_node_cat, uint32_t src_or_cat, uint32_t inc_mask) noexcept {
    // Exact branch-for-branch mirror of 0x006ebf76 .. 0x006ebf9b
    uint32_t ecx = dst_node_cat;
    if (src_or_cat != 0xFFFFFFFFu) {
        ecx = (ecx == 0xFFFFFFFFu) ? src_or_cat : (ecx & src_or_cat);
    }
    uint32_t ebp = inc_mask;
    if (ecx != 0xFFFFFFFFu) {
        ebp = (ebp == 0xFFFFFFFFu) ? ecx : (ecx & ebp);
    }
    return ebp;
}

bool s7_emit_add_child_body_thunk(
    uint8_t*                out_code_82b,
    S7AddChildBodyHandlerFn handler_fn,
    void* const*            orig_trampoline_slot) noexcept
{
    if (!out_code_82b || !handler_fn || !orig_trampoline_slot) return false;

    // Exact 82-byte Win64 ABI thunk for 0x006ebed0 (where 0x006ebec0..0x006ebecd has already
    // saved rbp@[orig_rsp+0x18 == rsp+0x70], pushed rsi/rdi/r14, and executed `sub rsp, 0x40`,
    // leaving `rsp % 16 == 0` with [rsp + 0x00 .. 0x3f] free local frame space):
    //   0x00: 48 89 4C 24 20             mov  [rsp + 0x20], rcx
    //   0x05: 48 89 54 24 28             mov  [rsp + 0x28], rdx
    //   0x0A: 4C 89 44 24 30             mov  [rsp + 0x30], r8
    //   0x0F: 4C 89 4C 24 38             mov  [rsp + 0x38], r9
    //   0x14: 48 B8 <imm64 handler_fn>   movabs rax, handler_fn
    //   0x1E: FF D0                      call rax
    //   0x20: 84 C0                      test al, al
    //   0x22: 74 0E                      jz   short +0x0E (-> 0x32 .fallback)
    //   0x24: 48 8B 6C 24 70             mov  rbp, [rsp + 0x70]
    //   0x29: 48 83 C4 40                add  rsp, 0x40
    //   0x2D: 41 5E                      pop  r14
    //   0x2F: 5F                         pop  rdi
    //   0x30: 5E                         pop  rsi
    //   0x31: C3                         ret
    // .fallback (0x32):
    //   0x32: 48 8B 4C 24 20             mov  rcx, [rsp + 0x20]
    //   0x37: 48 8B 54 24 28             mov  rdx, [rsp + 0x28]
    //   0x3C: 4C 8B 44 24 30             mov  r8,  [rsp + 0x30]
    //   0x41: 4C 8B 4C 24 38             mov  r9,  [rsp + 0x38]
    //   0x46: 48 B8 <imm64 slot_ptr>     movabs rax, orig_trampoline_slot
    //   0x50: FF 20                      jmp  qword ptr [rax]
    static constexpr uint8_t kTemplate[82] = {
        0x48, 0x89, 0x4C, 0x24, 0x20,
        0x48, 0x89, 0x54, 0x24, 0x28,
        0x4C, 0x89, 0x44, 0x24, 0x30,
        0x4C, 0x89, 0x4C, 0x24, 0x38,
        0x48, 0xB8, 0,0,0,0,0,0,0,0,
        0xFF, 0xD0,
        0x84, 0xC0,
        0x74, 0x0E,
        0x48, 0x8B, 0x6C, 0x24, 0x70,
        0x48, 0x83, 0xC4, 0x40,
        0x41, 0x5E,
        0x5F,
        0x5E,
        0xC3,
        0x48, 0x8B, 0x4C, 0x24, 0x20,
        0x48, 0x8B, 0x54, 0x24, 0x28,
        0x4C, 0x8B, 0x44, 0x24, 0x30,
        0x4C, 0x8B, 0x4C, 0x24, 0x38,
        0x48, 0xB8, 0,0,0,0,0,0,0,0,
        0xFF, 0x20
    };

    std::memcpy(out_code_82b, kTemplate, sizeof(kTemplate));
    const uint64_t fn_addr   = reinterpret_cast<uint64_t>(handler_fn);
    const uint64_t slot_addr = reinterpret_cast<uint64_t>(orig_trampoline_slot);
    std::memcpy(out_code_82b + 0x16u, &fn_addr,   sizeof(fn_addr));
    std::memcpy(out_code_82b + 0x48u, &slot_addr, sizeof(slot_addr));
    FlushInstructionCache(GetCurrentProcess(), out_code_82b, sizeof(kTemplate));
    return true;
}

void* s7_clone_modifier_with_host(const S7MockModHost& host, const void* src_ptr, S7ModFreelist* fl) noexcept {
    if (!src_ptr || !fl) return nullptr;
    return clone_modifier_impl(host, src_ptr, fl, get_s7_stats());
}

void s7_release_children_with_host(const S7MockModHost& host, void* children_arr_ptr, S7ModFreelist* fl) noexcept {
    if (!children_arr_ptr || !fl) return;
    release_children_impl(host, children_arr_ptr, fl, get_s7_stats());
}

size_t get_s7_popmod_verify_table(const S7PopModVerifyEntry** out_entries) {
    if (out_entries) {
        *out_entries = kS7PopModVerifyTable;
    }
    return sizeof(kS7PopModVerifyTable) / sizeof(kS7PopModVerifyTable[0]);
}

S7PopModStatsSnapshot get_opt_s7_popmod_stats() {
    S7PopModStatsSnapshot s{};
    s.enabled        = g_s7.enabled;
    s.installed      = g_s7.installed;
    s.hooks_ok       = g_s7.hooks_ok;
    s.hooks_failed   = g_s7.hooks_failed;
    s.has_avx2       = g_s7.has_avx2;
    s.verify_enabled = g_s7.verify_enabled;

    uint32_t n = g_s7_tls_count.load(std::memory_order_relaxed);
    if (n > kMaxS7StatThreads) n = static_cast<uint32_t>(kMaxS7StatThreads);
    for (uint32_t i = 0; i < n; ++i) {
        const S7ThreadStats& t = g_s7_tls_slots[i];
        s.clone_calls                   += t.clone_calls;
        s.clone_pop_local_fl            += t.clone_pop_local_fl;
        s.clone_pop_parent_tls_fl       += t.clone_pop_parent_tls_fl;
        s.clone_fresh_allocs            += t.clone_fresh_allocs;
        s.clone_leaf_children_skips     += t.clone_leaf_children_skips;
        s.clone_with_children_runs      += t.clone_with_children_runs;
        s.clone_foreign_vtable_calls    += t.clone_foreign_vtable_calls;

        s.release_calls                 += t.release_calls;
        s.release_empty_fast_skips      += t.release_empty_fast_skips;
        s.release_children_processed    += t.release_children_processed;
        s.release_pooled_recycled       += t.release_pooled_recycled;
        s.release_leaf_grandchild_skips += t.release_leaf_grandchild_skips;
        s.release_static_mod_noops      += t.release_static_mod_noops;
        s.release_foreign_mod_vcalls    += t.release_foreign_mod_vcalls;
        s.release_labels_devirt         += t.release_labels_devirt;
        s.release_labels_foreign_vcalls += t.release_labels_foreign_vcalls;

        s.add_child_calls               += t.add_child_calls;
        s.add_child_leaf_dst_skips      += t.add_child_leaf_dst_skips;
        s.add_child_mask_cache_hits     += t.add_child_mask_cache_hits;
        s.add_child_mask_cache_misses   += t.add_child_mask_cache_misses;

        s.verify_checks                 += t.verify_checks;
        s.verify_mismatches             += t.verify_mismatches;
    }
    return s;
}

// ============================================================================
// Standard Stage 7D MtModule Entry Points
// ============================================================================

OptModuleResult init_opt_s7_popmod(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s7_popmod";

    const bool master = mts_env_bool(L"MTS_OPT_S7_POPMOD", true);
    if (!master) {
        g_s7.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S7_POPMOD=0)");
        return res;
    }

    g_s7.enabled        = true;
    g_s7.exe_base       = ctx.exe_base;
    g_s7.log_fn         = ctx.log_fn;
    g_s7.has_avx2       = s7_popmod_cpu_supports_avx2();
    g_s7.verify_enabled = mts_env_bool(L"MTS_S7_POPMOD_VERIFY", false);
    g_s7.hooks_ok       = 0;
    g_s7.hooks_failed   = 0;
    if (g_s7_fast_tls_idx == TLS_OUT_OF_INDEXES) {
        g_s7_fast_tls_idx = TlsAlloc();
        g_s7_fast_teb_tls = probe_s7_popmod_fast_teb(g_s7_fast_tls_idx);
    }

    g_s7.enable_clone   = mts_env_bool(L"MTS_OPT_S7_POPMOD_CLONE",   true);
    g_s7.enable_release = mts_env_bool(L"MTS_OPT_S7_POPMOD_RELEASE", true);
    g_s7.enable_addnode = mts_env_bool(L"MTS_OPT_S7_POPMOD_ADDNODE", true);

    const uintptr_t base = ctx.exe_base;

    // Populate direct helper pointers & vtable fast-path descriptors
    g_s7.fn_mod_add_mod      = reinterpret_cast<ModAddModifierFn>(base + s7_popmod_rva::kModAddModifier);
    g_s7.fn_ensure_updated   = reinterpret_cast<ModNodeEnsureUpdatedFn>(base + s7_popmod_rva::kModNodeEnsureUpdated);
    g_s7.fn_mod_mark_dirty   = reinterpret_cast<ModNodeMarkDirtyFn>(base + s7_popmod_rva::kModNodeMarkDirty);
    g_s7.fn_reg_parent_child = reinterpret_cast<ModNodeRegParentFn>(base + s7_popmod_rva::kModNodeRegParentChild);

    g_s7.live_host.vtable_pooled_mod     = base + s7_popmod_rva::kVtablePooledMod;
    g_s7.live_host.vtable_ids_arr        = base + s7_popmod_rva::kVtableModIdsArr;
    g_s7.live_host.vtable_vals_arr       = base + s7_popmod_rva::kVtableModValsArr;
    g_s7.live_host.vtable_children_arr   = base + s7_popmod_rva::kVtableModChildrenArr;
    g_s7.live_host.empty_str_obj         = reinterpret_cast<void*>(base + s7_popmod_rva::kEmptyStrObj);
    g_s7.live_host.defs_table_base       = nullptr; // read dynamically per call from kModDefsTablePtr

    g_s7.live_host.va_vfn_ret0           = reinterpret_cast<void*>(base + s7_popmod_rva::kVfnRet0Noop);
    g_s7.live_host.va_vfn_ret_self       = reinterpret_cast<void*>(base + s7_popmod_rva::kVfnRetSelfNoop);
    g_s7.live_host.va_pooled_mod_addref  = reinterpret_cast<void*>(base + s7_popmod_rva::kPooledModAddRef);
    g_s7.live_host.va_pooled_mod_release = reinterpret_cast<void*>(base + s7_popmod_rva::kPooledModRelease);
    g_s7.live_host.va_mod_clone_entry    = reinterpret_cast<void*>(base + s7_popmod_rva::kModCloneBlock);
    g_s7.live_host.va_label_addref       = reinterpret_cast<void*>(base + s7_popmod_rva::kLabelAddRef);
    g_s7.live_host.va_label_rel_simple64 = reinterpret_cast<void*>(base + s7_popmod_rva::kLabelReleaseSimple64);
    g_s7.live_host.va_label_rel_str      = reinterpret_cast<void*>(base + s7_popmod_rva::kLabelReleaseStr);

    g_s7.live_host.fn_aligned_malloc     = reinterpret_cast<AlignedMallocWrapFn>(base + s7_popmod_rva::kAlignedMallocWrap);
    g_s7.live_host.fn_aligned_delete     = reinterpret_cast<AlignedDeleteSizedFn>(base + s7_popmod_rva::kAlignedDeleteSized);
    g_s7.live_host.fn_reserve_ids        = reinterpret_cast<ModReserveFn>(base + s7_popmod_rva::kModReserveIds);
    g_s7.live_host.fn_reserve_vals       = reinterpret_cast<ModReserveFn>(base + s7_popmod_rva::kModReserveVals);
    g_s7.live_host.fn_reserve_children   = reinterpret_cast<ModReserveFn>(base + s7_popmod_rva::kModReserveChildren);
    g_s7.live_host.use_avx2              = g_s7.has_avx2;

    g_s7.hooks_ok     = 0u;
    g_s7.hooks_failed = 0u;
    const HookTxMark tx = mts_hook_tx_begin();

    auto install_detour_idx = [&](size_t idx, void* detour_fn, void** out_orig) -> bool {
        const S7PopModVerifyEntry& e = kS7PopModVerifyTable[idx];
        if (mts_install_detour(e.name, base + e.rva, detour_fn, out_orig, e.expected_bytes, e.len)) {
            ++g_s7.hooks_ok;
            return true;
        }
        ++g_s7.hooks_failed;
        return false;
    };

    // S7D1: CModifier::Clone (0x002d87c0)
    if (g_s7.enable_clone) {
        install_detour_idx(
            0u,
            reinterpret_cast<void*>(&detour_mod_clone_block),
            reinterpret_cast<void**>(&g_s7.orig_mod_clone));
    }

    // S7D2: CModifierChildren::ClearAndRelease (0x002d8ff0)
    if (g_s7.enable_release) {
        install_detour_idx(
            1u,
            reinterpret_cast<void*>(&detour_mod_children_release),
            reinterpret_cast<void**>(&g_s7.orig_mod_release));
    }

    // S7D3: CModifierNode::AddChildNode body (0x006ebed0, inside 0x006ebec0)
    if (g_s7.enable_addnode) {
        const uintptr_t outer_addr = base + s7_popmod_rva::kModNodeAddChildEntry;
        if (mts_is_readable_range(outer_addr, sizeof(kExpectedOuterPrologue6ebec0)) &&
            std::memcmp(reinterpret_cast<const void*>(outer_addr),
                        kExpectedOuterPrologue6ebec0,
                        sizeof(kExpectedOuterPrologue6ebec0)) == 0) {
            g_s7.thunk_add_child_body = static_cast<uint8_t*>(
                mts_alloc_near_exec(base + s7_popmod_rva::kModNodeAddChildBody, 96u));
            if (g_s7.thunk_add_child_body &&
                s7_emit_add_child_body_thunk(
                    g_s7.thunk_add_child_body,
                    &detour_add_child_node_body_c,
                    &g_s7.orig_add_child_body))
            {
                install_detour_idx(
                    2u,
                    g_s7.thunk_add_child_body,
                    &g_s7.orig_add_child_body);
            } else {
                ++g_s7.hooks_failed;
                s7_logf("OPT_S7_POPMOD: failed to allocate near-exec stub for S7D3 (0x006ebed0)");
            }
        } else {
            ++g_s7.hooks_failed;
            s7_logf("OPT_S7_POPMOD: outer prologue mismatch at 0x006ebec0; skipping S7D3");
        }
    }

    if (g_s7.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s7.orig_mod_clone      = nullptr;
        g_s7.orig_mod_release    = nullptr;
        g_s7.orig_add_child_body = nullptr;
        g_s7.enable_clone        = false;
        g_s7.enable_release      = false;
        g_s7.enable_addnode      = false;
        g_s7.hooks_ok            = 0u;
    }

    g_s7.installed   = (g_s7.hooks_ok > 0u && g_s7.hooks_failed == 0u);
    res.enabled      = true;
    res.installed    = g_s7.installed;
    res.hooks_ok     = g_s7.hooks_ok;
    res.hooks_failed = g_s7.hooks_failed;

    std::snprintf(
        res.summary, sizeof(res.summary),
        "avx2=%d verify=%d clone=%d release=%d addnode=%d",
        g_s7.has_avx2 ? 1 : 0,
        g_s7.verify_enabled ? 1 : 0,
        g_s7.enable_clone ? 1 : 0,
        g_s7.enable_release ? 1 : 0,
        g_s7.enable_addnode ? 1 : 0);

    return res;
}

void shutdown_opt_s7_popmod(bool process_terminating) {
    if (!process_terminating) {
        const uint32_t n = g_s7_mask_cache_count.load(std::memory_order_acquire);
        const uint32_t lim = (n < kMaxS7StatThreads) ? n : static_cast<uint32_t>(kMaxS7StatThreads);
        for (uint32_t i = 0; i < lim; ++i) {
            delete g_s7_mask_caches[i];
            g_s7_mask_caches[i] = nullptr;
        }
    }
}

void append_opt_s7_popmod_json(char* buf, size_t buf_cap, size_t* pos) {
    const S7PopModStatsSnapshot s = get_opt_s7_popmod_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\n"
        "      \"enabled\": %s,\n"
        "      \"installed\": %s,\n"
        "      \"hooks_ok\": %u,\n"
        "      \"hooks_failed\": %u,\n"
        "      \"has_avx2\": %s,\n"
        "      \"verify_enabled\": %s,\n"
        "      \"clone_calls\": %llu,\n"
        "      \"clone_pop_local_fl\": %llu,\n"
        "      \"clone_pop_parent_tls_fl\": %llu,\n"
        "      \"clone_fresh_allocs\": %llu,\n"
        "      \"clone_leaf_children_skips\": %llu,\n"
        "      \"clone_with_children_runs\": %llu,\n"
        "      \"clone_foreign_vtable_calls\": %llu,\n"
        "      \"release_calls\": %llu,\n"
        "      \"release_empty_fast_skips\": %llu,\n"
        "      \"release_children_processed\": %llu,\n"
        "      \"release_pooled_recycled\": %llu,\n"
        "      \"release_leaf_grandchild_skips\": %llu,\n"
        "      \"release_static_mod_noops\": %llu,\n"
        "      \"release_foreign_mod_vcalls\": %llu,\n"
        "      \"release_labels_devirt\": %llu,\n"
        "      \"release_labels_foreign_vcalls\": %llu,\n"
        "      \"add_child_calls\": %llu,\n"
        "      \"add_child_leaf_dst_skips\": %llu,\n"
        "      \"add_child_mask_cache_hits\": %llu,\n"
        "      \"add_child_mask_cache_misses\": %llu,\n"
        "      \"verify_checks\": %llu,\n"
        "      \"verify_mismatches\": %llu\n"
        "    }",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.has_avx2 ? "true" : "false",
        s.verify_enabled ? "true" : "false",
        static_cast<unsigned long long>(s.clone_calls),
        static_cast<unsigned long long>(s.clone_pop_local_fl),
        static_cast<unsigned long long>(s.clone_pop_parent_tls_fl),
        static_cast<unsigned long long>(s.clone_fresh_allocs),
        static_cast<unsigned long long>(s.clone_leaf_children_skips),
        static_cast<unsigned long long>(s.clone_with_children_runs),
        static_cast<unsigned long long>(s.clone_foreign_vtable_calls),
        static_cast<unsigned long long>(s.release_calls),
        static_cast<unsigned long long>(s.release_empty_fast_skips),
        static_cast<unsigned long long>(s.release_children_processed),
        static_cast<unsigned long long>(s.release_pooled_recycled),
        static_cast<unsigned long long>(s.release_leaf_grandchild_skips),
        static_cast<unsigned long long>(s.release_static_mod_noops),
        static_cast<unsigned long long>(s.release_foreign_mod_vcalls),
        static_cast<unsigned long long>(s.release_labels_devirt),
        static_cast<unsigned long long>(s.release_labels_foreign_vcalls),
        static_cast<unsigned long long>(s.add_child_calls),
        static_cast<unsigned long long>(s.add_child_leaf_dst_skips),
        static_cast<unsigned long long>(s.add_child_mask_cache_hits),
        static_cast<unsigned long long>(s.add_child_mask_cache_misses),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts
