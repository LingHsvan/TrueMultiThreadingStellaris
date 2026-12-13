#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s8a_popmod_lazy.h"

#include <atomic>
#include <climits>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <windows.h>

#ifdef _MSC_VER
#pragma warning(disable : 4324) // structure padded due to alignas specifier in mock structs
#endif

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", msg);
    }
}

// ============================================================================
// Mock Clausewitz Structs Matching Audited Stellaris v4.6.2 Offsets 1:1
// ============================================================================

struct MockModVal16 {
    int64_t val;
    int32_t id;
    int32_t pad;
};
static_assert(sizeof(MockModVal16) == 16u, "MockModVal16 must be 16B");

struct MockModChild32 {
    void*    child_mod;   // +0x00
    int64_t  scale;       // +0x08
    void*    label;       // +0x10
    uint32_t mask;        // +0x18
    uint8_t  has_label;   // +0x1c
    uint8_t  pad[3];      // +0x1d
};
static_assert(sizeof(MockModChild32) == 32u, "MockModChild32 must be 32B");

// 256-byte CModifier mock with exact audited offsets:
//   +0x10 m_Ids.data, +0x18 m_Ids.cap, +0x1c m_Ids.size
//   +0x38 m_Vals.data, +0x40 m_Vals.cap, +0x44 m_Vals.size
//   +0x90 m_Children.data, +0x98 m_Children.cap, +0x9c m_Children.size
//   +0xa8 m_nTrackDepth, +0xac m_CategoryMask
struct alignas(16) MockCModifier {
    uint8_t raw[0x100];

    static constexpr int32_t kCap = 16;
    int32_t        ids_storage[kCap];
    MockModVal16   vals_storage[kCap];
    MockModChild32 children_storage[kCap];

    void init(int32_t track_depth = 1, uint32_t cat_mask = 0xFFFFFFFFu) noexcept {
        std::memset(this, 0, sizeof(*this));
        *reinterpret_cast<int32_t**>(raw + mts::s8::s8a_rva::kModIdsDataOff)            = ids_storage;
        *reinterpret_cast<int32_t*>(raw + mts::s8::s8a_rva::kModIdsCapOff)              = kCap;
        *reinterpret_cast<int32_t*>(raw + mts::s8::s8a_rva::kModIdsSizeOff)             = 0;
        *reinterpret_cast<MockModVal16**>(raw + mts::s8::s8a_rva::kModValsDataOff)      = vals_storage;
        *reinterpret_cast<int32_t*>(raw + mts::s8::s8a_rva::kModValsCapOff)             = kCap;
        *reinterpret_cast<int32_t*>(raw + mts::s8::s8a_rva::kModValsSizeOff)            = 0;
        *reinterpret_cast<MockModChild32**>(raw + mts::s8::s8a_rva::kModChildrenDataOff)= children_storage;
        *reinterpret_cast<int32_t*>(raw + 0x98u)                                        = kCap;
        *reinterpret_cast<int32_t*>(raw + mts::s8::s8a_rva::kModChildrenSizeOff)        = 0;
        *reinterpret_cast<int32_t*>(raw + mts::s8::s8a_rva::kModTrackDepthOff)          = track_depth;
        *reinterpret_cast<uint32_t*>(raw + 0xacu)                                       = cat_mask;
    }

    int32_t  ids_size() const noexcept      { return *reinterpret_cast<const int32_t*>(raw + 0x1cu); }
    int32_t  vals_size() const noexcept     { return *reinterpret_cast<const int32_t*>(raw + 0x44u); }
    int32_t  children_size() const noexcept { return *reinterpret_cast<const int32_t*>(raw + 0x9cu); }
    int32_t  track_depth() const noexcept   { return *reinterpret_cast<const int32_t*>(raw + 0xa8u); }
    void     set_track_depth(int32_t d) noexcept { *reinterpret_cast<int32_t*>(raw + 0xa8u) = d; }
};

// Mock CPopGroup with exact audited layout:
//   +0x10 uint32_t handle
//   +0x18 CModifierNode (size 0x168)
//     node + 0x50  (pg + 0x68): embedded CModifier (0xb8 bytes inside node)
//     node + 0xfc  (pg + 0x114): category mask
//     node + 0x108 (pg + 0x120): uint8_t m_bDirty
//     node + 0x110 (pg + 0x128): SRWLOCK (8 bytes, KERNEL32!InitializeSRWLock in 0x00750c1b)
//     node + 0x124 (pg + 0x13c): uint32_t child CHashSet spinlock
//     node + 0x138 (pg + 0x150): uint32_t child CHashSet count
//     node + 0x150 (pg + 0x168): CModifierFreelist
struct alignas(64) MockCPopGroup {
    uint8_t raw[0x200];

    static constexpr int32_t kCap = 16;
    int32_t        ids_storage[kCap];
    MockModVal16   vals_storage[kCap];
    MockModChild32 children_storage[kCap];
    int64_t        sim_bonus_factor;
    int32_t        base_mod_seed;

    void init(uint32_t handle, int32_t seed, int64_t bonus = 100000LL) noexcept {
        std::memset(raw, 0, sizeof(raw));
        std::memset(ids_storage, 0, sizeof(ids_storage));
        std::memset(vals_storage, 0, sizeof(vals_storage));
        std::memset(children_storage, 0, sizeof(children_storage));
        sim_bonus_factor = bonus;
        base_mod_seed    = seed;

        *reinterpret_cast<uint32_t*>(raw + mts::s8::s8a_rva::kPopGroupHandleOff) = handle;
        uint8_t* mod = mod_bytes();
        *reinterpret_cast<int32_t**>(mod + mts::s8::s8a_rva::kModIdsDataOff)             = ids_storage;
        *reinterpret_cast<int32_t*>(mod + mts::s8::s8a_rva::kModIdsCapOff)               = kCap;
        *reinterpret_cast<int32_t*>(mod + mts::s8::s8a_rva::kModIdsSizeOff)              = 0;
        *reinterpret_cast<MockModVal16**>(mod + mts::s8::s8a_rva::kModValsDataOff)       = vals_storage;
        *reinterpret_cast<int32_t*>(mod + mts::s8::s8a_rva::kModValsCapOff)              = kCap;
        *reinterpret_cast<int32_t*>(mod + mts::s8::s8a_rva::kModValsSizeOff)             = 0;
        *reinterpret_cast<MockModChild32**>(mod + mts::s8::s8a_rva::kModChildrenDataOff) = children_storage;
        *reinterpret_cast<int32_t*>(mod + 0x98u)                                         = kCap;
        *reinterpret_cast<int32_t*>(mod + mts::s8::s8a_rva::kModChildrenSizeOff)         = 0;
        *reinterpret_cast<int32_t*>(mod + mts::s8::s8a_rva::kModTrackDepthOff)           = 1;
        *reinterpret_cast<uint32_t*>(mod + 0xacu)                                        = 0xFFFFFFFFu;

        InitializeSRWLock(srw_lock());
    }

    void destroy() noexcept {}

    uint8_t*       node_bytes() noexcept      { return raw + mts::s8::s8a_rva::kPopGroupModNodeOff; }
    uint8_t*       mod_bytes() noexcept       { return raw + mts::s8::s8a_rva::kPopGroupModOff; }
    const uint8_t* mod_bytes() const noexcept { return raw + mts::s8::s8a_rva::kPopGroupModOff; }
    PSRWLOCK       srw_lock() noexcept        { return reinterpret_cast<PSRWLOCK>(node_bytes() + mts::s8::s8a_rva::kModNodeSrwLockOff); }

    int32_t ids_size() const noexcept      { return *reinterpret_cast<const int32_t*>(mod_bytes() + 0x1cu); }
    int32_t vals_size() const noexcept     { return *reinterpret_cast<const int32_t*>(mod_bytes() + 0x44u); }
    int32_t children_size() const noexcept { return *reinterpret_cast<const int32_t*>(mod_bytes() + 0x9cu); }
    int32_t track_depth() const noexcept   { return *reinterpret_cast<const int32_t*>(mod_bytes() + 0xa8u); }
};

struct MockEntityPoolSlot16 {
    uint64_t meta;
    void*    ptr;
};
static_assert(sizeof(MockEntityPoolSlot16) == 16u, "CEntityPool slot must be 16B");

struct MockEntityPool {
    uint8_t                           raw[0x40];
    std::vector<MockEntityPoolSlot16> slots;

    void init(uint32_t capacity) {
        std::memset(raw, 0, sizeof(raw));
        slots.assign(capacity, MockEntityPoolSlot16{ 0ULL, nullptr });
        *reinterpret_cast<MockEntityPoolSlot16**>(raw + mts::s8::s8a_rva::kPoolSlotsPtrOff) = slots.data();
        *reinterpret_cast<uint32_t*>(raw + mts::s8::s8a_rva::kPoolCapacityOff)              = capacity;
        *reinterpret_cast<int32_t*>(raw + mts::s8::s8a_rva::kPoolMaxIdOff)                  = -1;
    }

    void set_slot(uint32_t slot_idx, void* pg_ptr) noexcept {
        slots[slot_idx].ptr = pg_ptr;
        int32_t& max_id = *reinterpret_cast<int32_t*>(raw + mts::s8::s8a_rva::kPoolMaxIdOff);
        if (pg_ptr && static_cast<int32_t>(slot_idx) > max_id) {
            max_id = static_cast<int32_t>(slot_idx);
        }
    }
};

// Mock counters for clone / clear / mark_dirty invocations
std::atomic<uint64_t> g_mock_clone_calls{ 0 };
std::atomic<uint64_t> g_mock_clear_calls{ 0 };
std::atomic<uint64_t> g_mock_mark_dirty_calls{ 0 };
std::atomic<uint32_t> g_last_mark_dirty_mask{ 0 };
std::atomic<uint8_t>  g_observed_mgr_track_during_rebuild{ 0xFFu };
uint8_t               g_mock_mgr[0xA00] = {};

void __fastcall mock_clear_mod(void* mod_ptr, void* /*freelist*/) {
    g_mock_clear_calls.fetch_add(1u, std::memory_order_relaxed);
    auto* mod = static_cast<uint8_t*>(mod_ptr);
    *reinterpret_cast<int32_t*>(mod + mts::s8::s8a_rva::kModIdsSizeOff)      = 0;
    *reinterpret_cast<int32_t*>(mod + mts::s8::s8a_rva::kModValsSizeOff)     = 0;
    *reinterpret_cast<int32_t*>(mod + mts::s8::s8a_rva::kModChildrenSizeOff) = 0;
}

void append_mod_entry(
    uint8_t* mod,
    int32_t  mod_id,
    int64_t  scaled_val,
    int64_t  child_scale,
    uint32_t child_mask,
    void*    child_src_tag,
    void*    label_tag) noexcept
{
    int32_t* ids       = *reinterpret_cast<int32_t**>(mod + 0x10u);
    int32_t& ids_sz    = *reinterpret_cast<int32_t*>(mod + 0x1cu);
    int32_t  ids_cap   = *reinterpret_cast<const int32_t*>(mod + 0x18u);
    auto*    vals      = *reinterpret_cast<MockModVal16**>(mod + 0x38u);
    int32_t& vals_sz   = *reinterpret_cast<int32_t*>(mod + 0x44u);
    int32_t  vals_cap  = *reinterpret_cast<const int32_t*>(mod + 0x40u);

    // Accumulate if mod_id already exists, else append (mirrors CModifier::AddEntry)
    bool merged = false;
    for (int32_t i = 0; i < ids_sz; ++i) {
        if (ids[i] == mod_id) {
            vals[i].val += scaled_val;
            merged = true;
            break;
        }
    }
    if (!merged && ids_sz < ids_cap && vals_sz < vals_cap) {
        ids[ids_sz++]  = mod_id;
        vals[vals_sz++] = MockModVal16{ scaled_val, mod_id, 0 };
    }

    // Exact mirror of 0x002ca131: ONLY clone & populate m_Children when [mod + 0xa8] > 0!
    const int32_t track_depth = *reinterpret_cast<const int32_t*>(mod + 0xa8u);
    if (track_depth > 0) {
        g_mock_clone_calls.fetch_add(1u, std::memory_order_relaxed);
        auto*    ch     = *reinterpret_cast<MockModChild32**>(mod + 0x90u);
        int32_t& ch_sz  = *reinterpret_cast<int32_t*>(mod + 0x9cu);
        int32_t  ch_cap = *reinterpret_cast<const int32_t*>(mod + 0x98u);
        if (ch && ch_sz < ch_cap) {
            ch[ch_sz++] = MockModChild32{
                child_src_tag,
                child_scale,
                label_tag,
                child_mask,
                static_cast<uint8_t>(label_tag ? 1u : 0u),
                { 0, 0, 0 }
            };
        }
    }
}

void __fastcall mock_orig_rebuild_popgroup_mod(void* pg_ptr, void* node_ptr) {
    auto* pg  = reinterpret_cast<MockCPopGroup*>(pg_ptr);
    auto* mod = static_cast<uint8_t*>(node_ptr) + mts::s8::s8a_rva::kModNodeModOff;

    g_observed_mgr_track_during_rebuild.store(
        g_mock_mgr[mts::s8::s8a_rva::kModMgrTrackDirtyOff], std::memory_order_relaxed);

    if ((pg->raw[mts::s8::s8a_rva::kPopGroupFlagsOff] & 1u) != 0u) {
        return;
    }

    // Simulate 6 modifier sources (planet, country, job, species, strata, ethics)
    for (int32_t s = 0; s < 6; ++s) {
        const int32_t mod_id = (pg->base_mod_seed + s) % 5; // includes duplicate merge!
        const int64_t val    = ((static_cast<int64_t>(pg->base_mod_seed) * 17LL + s * 131LL) * pg->sim_bonus_factor) / 100000LL;
        void* src_tag        = reinterpret_cast<void*>(static_cast<uintptr_t>(0xBEEF0000u + static_cast<uint32_t>(s)));
        void* lbl_tag        = (s & 1) ? reinterpret_cast<void*>(static_cast<uintptr_t>(0xCAFE0000u + static_cast<uint32_t>(s))) : nullptr;
        append_mod_entry(mod, mod_id, val, 100000LL + s * 5000LL, 0x00FF00FFu, src_tag, lbl_tag);
    }
}

void __fastcall mock_mod_add_mod(
    void*       dst_mod_ptr,
    const void* src_mod_ptr,
    void*       /*freelist*/,
    int64_t     scale,
    uint32_t    inc_mask,
    uint32_t    /*exc_mask*/,
    const void* label_override)
{
    if (!dst_mod_ptr || !src_mod_ptr || inc_mask == 0u) {
        return;
    }
    auto*       dst = static_cast<uint8_t*>(dst_mod_ptr);
    const auto* src = static_cast<const uint8_t*>(src_mod_ptr);

    const int32_t       n_vals   = *reinterpret_cast<const int32_t*>(src + 0x44u);
    const auto* const   src_vals = *reinterpret_cast<const MockModVal16* const*>(src + 0x38u);
    if (n_vals <= 0 || !src_vals) {
        return;
    }
    for (int32_t i = 0; i < n_vals; ++i) {
        const int64_t scaled = mts::s8::s8a_fixed_mul_100000_ref(src_vals[i].val, scale);
        append_mod_entry(
            dst,
            src_vals[i].id,
            scaled,
            scale,
            inc_mask,
            const_cast<void*>(src_mod_ptr),
            const_cast<void*>(label_override));
    }
}

void __fastcall mock_mod_mark_dirty(void* /*dst_node*/, uint32_t mask) {
    g_mock_mark_dirty_calls.fetch_add(1u, std::memory_order_relaxed);
    g_last_mark_dirty_mask.store(mask, std::memory_order_relaxed);
}

// Mock tooltip readers recording exact m_Children count seen at read time + ABI args
struct TooltipReadCapture {
    int32_t   seen_children = -1;
    int32_t   seen_vals     = -1;
    uintptr_t arg_check     = 0;
};
thread_local TooltipReadCapture t_last_tooltip{};

void record_tooltip_mod(const void* mod, uintptr_t arg_sig) noexcept {
    t_last_tooltip.arg_check = arg_sig;
    if (mod) {
        const auto* m = static_cast<const uint8_t*>(mod);
        t_last_tooltip.seen_children = *reinterpret_cast<const int32_t*>(m + 0x9cu);
        t_last_tooltip.seen_vals     = *reinterpret_cast<const int32_t*>(m + 0x44u);
    } else {
        t_last_tooltip.seen_children = -2;
        t_last_tooltip.seen_vals     = -2;
    }
}

uintptr_t __fastcall mock_orig_get_tooltip(const void* mod, void* out_str, const void* fmt_opts) {
    record_tooltip_mod(mod, reinterpret_cast<uintptr_t>(out_str) ^ reinterpret_cast<uintptr_t>(fmt_opts));
    return reinterpret_cast<uintptr_t>(out_str);
}
uintptr_t __fastcall mock_orig_single_breakdown(
    const void* mod, void* out_str, int32_t mod_id, const void* ctx,
    uintptr_t a5, uintptr_t a6, uintptr_t a7)
{
    record_tooltip_mod(mod, static_cast<uintptr_t>(mod_id) ^ reinterpret_cast<uintptr_t>(ctx) ^ a5 ^ a6 ^ a7);
    return reinterpret_cast<uintptr_t>(out_str);
}
uintptr_t __fastcall mock_orig_entry_breakdown(
    const void* mod, void* out_str, int32_t mod_id, int32_t scale,
    uintptr_t a5, uintptr_t a6)
{
    record_tooltip_mod(mod, static_cast<uintptr_t>(mod_id) ^ static_cast<uintptr_t>(scale) ^ a5 ^ a6);
    return reinterpret_cast<uintptr_t>(out_str);
}
uintptr_t __fastcall mock_orig_filtered_breakdown(
    const void* mod, int32_t mod_id, void* out_str, int64_t scale,
    uintptr_t a5, uintptr_t a6, uintptr_t a7)
{
    record_tooltip_mod(mod, static_cast<uintptr_t>(mod_id) ^ static_cast<uintptr_t>(scale) ^ a5 ^ a6 ^ a7);
    return reinterpret_cast<uintptr_t>(out_str);
}
uintptr_t __fastcall mock_orig_econ_mult(
    void* a1, void* a2, uintptr_t a3, const void* mod,
    uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8)
{
    record_tooltip_mod(mod, reinterpret_cast<uintptr_t>(a1) ^ a3 ^ a5 ^ a6 ^ a7 ^ a8);
    return reinterpret_cast<uintptr_t>(a2);
}
uintptr_t __fastcall mock_orig_econ_add2(
    void* a1, void* a2, void* a3, uintptr_t a4, const void* mod,
    uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9)
{
    record_tooltip_mod(mod, reinterpret_cast<uintptr_t>(a1) ^ reinterpret_cast<uintptr_t>(a3) ^ a4 ^ a6 ^ a7 ^ a8 ^ a9);
    return reinterpret_cast<uintptr_t>(a2);
}
uintptr_t __fastcall mock_orig_econ_add1(
    void* a1, void* a2, void* a3, uintptr_t a4, const void* mod,
    uintptr_t a6, uintptr_t a7, uintptr_t a8, uintptr_t a9)
{
    record_tooltip_mod(mod, reinterpret_cast<uintptr_t>(a1) ^ reinterpret_cast<uintptr_t>(a3) ^ a4 ^ a6 ^ a7 ^ a8 ^ (a9 + 1u));
    return reinterpret_cast<uintptr_t>(a2);
}

mts::s8::S8aTestHarnessConfig make_base_harness_cfg(MockEntityPool* pool, void* null_sentinel, const void* defs = nullptr) {
    mts::s8::S8aTestHarnessConfig cfg{};
    cfg.popgroup_pool               = pool ? pool->raw : nullptr;
    cfg.popgroup_null               = null_sentinel;
    cfg.mod_node_mgr                = g_mock_mgr;
    cfg.mod_defs_base               = defs;
    cfg.verify_enabled              = false;
    cfg.lazy_active                 = true;
    cfg.addnode_active              = true;
    cfg.main_thread_id              = GetCurrentThreadId();
    cfg.fn_clear_mod                = &mock_clear_mod;
    cfg.fn_mod_add_mod              = &mock_mod_add_mod;
    cfg.fn_mod_mark_dirty           = &mock_mod_mark_dirty;
    cfg.orig_rebuild_popgroup_mod   = &mock_orig_rebuild_popgroup_mod;
    cfg.orig_mod_get_tooltip        = &mock_orig_get_tooltip;
    cfg.orig_mod_single_breakdown   = &mock_orig_single_breakdown;
    cfg.orig_mod_entry_breakdown    = &mock_orig_entry_breakdown;
    cfg.orig_mod_filtered_breakdown = &mock_orig_filtered_breakdown;
    cfg.orig_econ_tooltip_mult      = &mock_orig_econ_mult;
    cfg.orig_econ_tooltip_add2      = &mock_orig_econ_add2;
    cfg.orig_econ_tooltip_add1      = &mock_orig_econ_add1;
    return cfg;
}

// ============================================================================
// Suite 1: Verify Table, Zero RVA Overlap & Live PE64 (.text + .pdata) Audit
// ============================================================================

void test_verify_table_and_live_pe64() {
    const mts::s8::S8aPopModLazyVerifyEntry* entries = nullptr;
    const size_t n = mts::s8::get_s8a_popmod_lazy_verify_table(&entries);
    check(n == 10u && entries != nullptr, "S8A verify_table exposes 10 exclusive detour entries");

    constexpr uint32_t kForbiddenRvas[] = {
        // opt_s5_daily & opt_daily
        0x002ca070u, 0x002c9bf0u, 0x002c9e30u, 0x002d7f60u, 0x002d86d0u, 0x002d4040u, 0x002d4bc0u,
        // opt_s7_popmod & opt_s7m_species_ethic
        0x002d87c0u, 0x002d8ff0u, 0x006ebed0u, 0x004966c0u,
        // Stage 8 siblings: s8b, s8c, s8d
        0x00d82a30u, 0x00d80ba0u, 0x00d813e0u, 0x00d81680u, 0x00e10e30u, 0x00da6560u,
        0x0073cb50u, 0x0073c140u, 0x0073c720u,
        0x00f42cb0u, 0x00f45990u, 0x00f49700u, 0x00ec8790u, 0x0034a230u, 0x00363190u, 0x007c1910u
    };

    for (size_t i = 0; i < n; ++i) {
        check(entries[i].name != nullptr &&
              entries[i].expected_bytes != nullptr &&
              entries[i].expected_len == 12u &&
              !entries[i].is_code_patch,
              "S8A verify_table entry has 12B detour signature");

        bool overlaps_forbidden = false;
        for (uint32_t f : kForbiddenRvas) {
            if (entries[i].rva < f + 14u && f < entries[i].rva + 14u) {
                overlaps_forbidden = true;
            }
        }
        check(!overlaps_forbidden, "S8A verify_table RVA has zero overlap with S5/S7/S8-sibling RVAs");

        for (size_t j = i + 1; j < n; ++j) {
            const bool overlaps_peer = (entries[i].rva < entries[j].rva + 14u) &&
                                       (entries[j].rva < entries[i].rva + 14u);
            check(!overlaps_peer, "S8A verify_table entries have mutually disjoint RVA ranges");
        }
    }

    wchar_t env_exe[MAX_PATH] = {};
    const wchar_t* candidates[3] = {
        nullptr,
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe"
    };
    if (GetEnvironmentVariableW(L"STELLARIS_V462_EXE", env_exe, MAX_PATH) > 0) {
        candidates[0] = env_exe;
    }

    HANDLE hf = INVALID_HANDLE_VALUE;
    for (const wchar_t* path : candidates) {
        if (!path) continue;
        hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf != INVALID_HANDLE_VALUE) break;
    }

    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("[SKIP] Local Stellaris v4.6.2 binary absent; skipping live PE64 signature audit.\n");
        return;
    }

    uint8_t hdr[4096] = {};
    DWORD rd = 0;
    if (ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
        const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE &&
            nt->Signature == IMAGE_NT_SIGNATURE &&
            nt->FileHeader.TimeDateStamp == 0x6B12A621u)
        {
            const IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
            const WORD nsec = nt->FileHeader.NumberOfSections;

            auto read_rva = [&](uint32_t rva, void* out_buf, size_t len) -> bool {
                for (WORD s = 0; s < nsec; ++s) {
                    const uint32_t va = secs[s].VirtualAddress;
                    const uint32_t sz = secs[s].SizeOfRawData;
                    if (rva >= va && rva + len <= va + sz) {
                        LARGE_INTEGER pos{};
                        pos.QuadPart = static_cast<LONGLONG>(secs[s].PointerToRawData) + static_cast<LONGLONG>(rva - va);
                        DWORD nr = 0;
                        return SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
                               ReadFile(hf, out_buf, static_cast<DWORD>(len), &nr, nullptr) &&
                               nr == len;
                    }
                }
                return false;
            };

            // Load .pdata RUNTIME_FUNCTION table to verify every hooked RVA is a top-level ENTRY
            const auto& exc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY> pdata(exc_dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
            const bool have_pdata = !pdata.empty() && read_rva(exc_dir.VirtualAddress, pdata.data(), exc_dir.Size);
            check(have_pdata, "Live PE64 .pdata directory loaded");

            for (size_t i = 0; i < n; ++i) {
                uint8_t actual[12] = {};
                const bool ok_read = read_rva(entries[i].rva, actual, 12u);
                check(ok_read && std::memcmp(actual, entries[i].expected_bytes, 12u) == 0,
                      entries[i].name);

                if (have_pdata) {
                    size_t lo = 0, hi = pdata.size();
                    bool is_entry = false;
                    while (lo < hi) {
                        const size_t mid = lo + (hi - lo) / 2u;
                        if (pdata[mid].BeginAddress < entries[i].rva) {
                            lo = mid + 1u;
                        } else {
                            hi = mid;
                        }
                    }
                    if (lo < pdata.size() && pdata[lo].BeginAddress == entries[i].rva) {
                        is_entry = true;
                    }
                    check(is_entry, "Live PE64 hooked RVA is an exact .pdata RUNTIME_FUNCTION BeginAddress");
                }
            }
        } else {
            std::printf("[SKIP] Found stellaris.exe is not v4.6.2 (0x6B12A621); skipping live PE64 check.\n");
        }
    }
    CloseHandle(hf);
}

// ============================================================================
// Suite 2: Background Rebuild Elision, Simulation Parity & [mod+0xa8]==1 at Rest
// ============================================================================

void test_simulation_parity_and_track_depth_at_rest() {
    MockEntityPool pool{};
    pool.init(64u);
    MockCPopGroup sentinel{};
    sentinel.init(0xFF000000u, 0);

    MockCPopGroup pg_van{};
    MockCPopGroup pg_opt{};
    pg_van.init(0x01000007u, 42);
    pg_opt.init(0x01000007u, 42);
    pool.set_slot(7u, &pg_opt);

    auto cfg = make_base_harness_cfg(&pool, &sentinel);
    cfg.verify_enabled = true;
    check(mts::s8::s8a_configure_test_harness(cfg), "configure_test_harness for Suite 2");

    // Vanilla baseline rebuild (with track_depth == 1)
    g_mock_clone_calls.store(0u, std::memory_order_relaxed);
    mock_orig_rebuild_popgroup_mod(&pg_van, pg_van.node_bytes());
    check(pg_van.children_size() == 6 && g_mock_clone_calls.load() == 6u,
          "vanilla baseline populates 6 m_Children clones");

    // Pre-seed stale m_Children on pg_opt to verify S8A1 clears pre-existing children once
    *reinterpret_cast<int32_t*>(pg_opt.mod_bytes() + 0x9cu) = 2;

    // Background S8A1 rebuild (with verify_enabled=false first so we check 0 clone calls)
    cfg.verify_enabled = false;
    mts::s8::s8a_configure_test_harness(cfg);
    g_mock_clone_calls.store(0u, std::memory_order_relaxed);
    g_mock_clear_calls.store(0u, std::memory_order_relaxed);

    mts::s8::s8a_detour_rebuild_popgroup_mod(&pg_opt, pg_opt.node_bytes());

    check(g_mock_clone_calls.load() == 0u, "S8A1 background rebuild executes ZERO m_Children clones");
    check(g_mock_clear_calls.load() == 1u, "S8A1 cleared pre-existing stale m_Children once");
    check(pg_opt.children_size() == 0, "S8A1 leaves m_Children empty during background rebuild");
    check(pg_opt.track_depth() == 1, "S8A1 restores [mod + 0xa8] == 1 at rest (savegame identical)");
    check(mts::s8::s8a_is_popgroup_handle_elided_for_test(0x01000007u), "S8A1 marks pg_handle elided");

    // Bit-exact m_Ids and m_Vals parity against vanilla
    check(pg_opt.ids_size() == pg_van.ids_size() && pg_opt.vals_size() == pg_van.vals_size(),
          "S8A1 m_Ids/m_Vals counts match vanilla");
    check(std::memcmp(pg_opt.ids_storage, pg_van.ids_storage,
                      static_cast<size_t>(pg_van.ids_size()) * sizeof(int32_t)) == 0,
          "S8A1 m_Ids array bit-identical to vanilla");
    check(std::memcmp(pg_opt.vals_storage, pg_van.vals_storage,
                      static_cast<size_t>(pg_van.vals_size()) * sizeof(MockModVal16)) == 0,
          "S8A1 m_Vals array bit-identical to vanilla");

    // Now run S8A1 with verify_enabled=true and confirm shadow parity check passes with 0 mismatches
    cfg.verify_enabled = true;
    mts::s8::s8a_configure_test_harness(cfg);
    mock_clear_mod(pg_opt.mod_bytes(), nullptr);
    mts::s8::s8a_detour_rebuild_popgroup_mod(&pg_opt, pg_opt.node_bytes());
    const auto st = mts::s8::get_s8a_popmod_lazy_stats();
    check(st.verify_checks == 1u && st.verify_mismatches == 0u,
          "S8A1 live shadow verifier reports 1 check and 0 mismatches");
    check(pg_opt.children_size() == 0 && pg_opt.track_depth() == 1,
          "S8A1 leaves node cleanly elided with track_depth==1 after shadow verify");

    pg_van.destroy();
    pg_opt.destroy();
    sentinel.destroy();
}

// ============================================================================
// Suite 3: Hardware Guard-Page Test Proving Zero `mod - 0x68` Invalid Derefs
// ============================================================================

void test_arbitrary_non_popgroup_pointers_memory_safety() {
    MockEntityPool pool{};
    pool.init(32u);
    MockCPopGroup sentinel{};
    sentinel.init(0xFF000000u, 1);
    MockCPopGroup active_pg{};
    active_pg.init(0x01000003u, 99);
    pool.set_slot(3u, &active_pg);

    auto cfg = make_base_harness_cfg(&pool, &sentinel);
    mts::s8::s8a_configure_test_harness(cfg);
    mts::s8::s8a_detour_rebuild_popgroup_mod(&active_pg, active_pg.node_bytes());

    // Allocate 2 pages: page 0 = PAGE_NOACCESS, page 1 = PAGE_READWRITE with MockCModifier at offset 0!
    // ANY read of `(uint8_t*)guard_mod - 0x68` (or even `guard_mod - 1`) hits PAGE_NOACCESS and crashes!
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const SIZE_T page_sz = si.dwPageSize ? si.dwPageSize : 4096u;
    uint8_t* region = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, page_sz * 2u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    check(region != nullptr, "allocated 2-page guard test buffer");
    if (region) {
        DWORD old_prot = 0;
        const BOOL prot_ok = VirtualProtect(region, page_sz, PAGE_NOACCESS, &old_prot);
        check(prot_ok != FALSE, "armed PAGE_NOACCESS hardware guard page immediately before CModifier*");

        auto* guard_mod = reinterpret_cast<MockCModifier*>(region + page_sz);
        guard_mod->init(1);

        int dummy_out = 0;
        // Exercise ALL 7 tooltip detours on the guard-page-adjacent non-PopGroup CModifier*
        mts::s8::s8a_detour_mod_get_tooltip(guard_mod->raw, &dummy_out, nullptr);
        mts::s8::s8a_detour_mod_single_breakdown(guard_mod->raw, &dummy_out, 1, nullptr, 11, 22, 33);
        mts::s8::s8a_detour_mod_entry_breakdown(guard_mod->raw, &dummy_out, 1, 100000, 44, 55);
        mts::s8::s8a_detour_mod_filtered_breakdown(guard_mod->raw, 1, &dummy_out, 100000, 66, 77, 88);
        mts::s8::s8a_detour_econ_tooltip_mult(&dummy_out, &dummy_out, 1, guard_mod->raw, 2, 3, 4, 5);
        mts::s8::s8a_detour_econ_tooltip_add2(&dummy_out, &dummy_out, nullptr, 1, guard_mod->raw, 2, 3, 4, 5);
        mts::s8::s8a_detour_econ_tooltip_add1(&dummy_out, &dummy_out, nullptr, 1, guard_mod->raw, 2, 3, 4, 5);

        // Also test stack CModifier, null sentinel CModifier, and nullptr
        MockCModifier stack_mod{};
        stack_mod.init(1);
        mts::s8::s8a_detour_mod_get_tooltip(stack_mod.raw, &dummy_out, nullptr);
        mts::s8::s8a_detour_mod_get_tooltip(sentinel.mod_bytes(), &dummy_out, nullptr);
        mts::s8::s8a_detour_mod_get_tooltip(nullptr, &dummy_out, nullptr);

        const auto st = mts::s8::get_s8a_popmod_lazy_stats();
        check(st.tooltip_non_popgroup == 9u && st.tooltip_materialized == 0u,
              "all 7 readers safely ignored guard-page/stack/sentinel CModifier* with 0 derefs of mod-0x68");

        VirtualFree(region, 0, MEM_RELEASE);
    }

    active_pg.destroy();
    sentinel.destroy();
}

// ============================================================================
// Suite 4: On-Demand Materialization Across All 7 Readers + OOS Drift Guard
// ============================================================================

void test_on_demand_materialization_all_7_readers() {
    MockEntityPool pool{};
    pool.init(64u);
    MockCPopGroup sentinel{};
    sentinel.init(0xFF000000u, 0);

    MockCPopGroup pgs[8];
    MockCPopGroup vans[8];
    for (uint32_t i = 0; i < 8u; ++i) {
        const uint32_t handle = (1u << 24) | (10u + i);
        pgs[i].init(handle, static_cast<int32_t>(100 + i * 7));
        vans[i].init(handle, static_cast<int32_t>(100 + i * 7));
        pool.set_slot(10u + i, &pgs[i]);
        mock_orig_rebuild_popgroup_mod(&vans[i], vans[i].node_bytes());
    }

    g_mock_mgr[mts::s8::s8a_rva::kModMgrTrackDirtyOff] = 1u;
    auto cfg = make_base_harness_cfg(&pool, &sentinel);
    mts::s8::s8a_configure_test_harness(cfg);

    for (uint32_t i = 0; i < 8u; ++i) {
        mts::s8::s8a_detour_rebuild_popgroup_mod(&pgs[i], pgs[i].node_bytes());
        check(pgs[i].children_size() == 0, "pg starts elided before tooltip query");
    }

    uintptr_t out_dummy = 0x12345678ULL;
    // Trigger materialization via each of the 7 distinct reader ABIs!
    mts::s8::s8a_detour_mod_get_tooltip(pgs[0].mod_bytes(), &out_dummy, reinterpret_cast<void*>(0x11ULL));
    check(t_last_tooltip.seen_children == 6 &&
          t_last_tooltip.arg_check == (reinterpret_cast<uintptr_t>(&out_dummy) ^ 0x11ULL),
          "S8A2 (0x002d6940) materialized 6 children before original reader ran");

    mts::s8::s8a_detour_mod_single_breakdown(pgs[1].mod_bytes(), &out_dummy, 3, reinterpret_cast<void*>(0x20ULL), 0xA1ULL, 0xA2ULL, 0xA3ULL);
    check(t_last_tooltip.seen_children == 6 &&
          t_last_tooltip.arg_check == (3ULL ^ 0x20ULL ^ 0xA1ULL ^ 0xA2ULL ^ 0xA3ULL),
          "S8A3 (0x00344df0) materialized 6 children and preserved 7 ABI args");

    mts::s8::s8a_detour_mod_entry_breakdown(pgs[2].mod_bytes(), &out_dummy, 4, 100000, 0xB1ULL, 0xB2ULL);
    check(t_last_tooltip.seen_children == 6 &&
          t_last_tooltip.arg_check == (4ULL ^ 100000ULL ^ 0xB1ULL ^ 0xB2ULL),
          "S8A4 (0x00344a40) materialized 6 children and preserved 6 ABI args");

    mts::s8::s8a_detour_mod_filtered_breakdown(pgs[3].mod_bytes(), 2, &out_dummy, 100000LL, 0xC1ULL, 0xC2ULL, 0xC3ULL);
    check(t_last_tooltip.seen_children == 6 &&
          t_last_tooltip.arg_check == (2ULL ^ 100000ULL ^ 0xC1ULL ^ 0xC2ULL ^ 0xC3ULL),
          "S8A5 (0x0049e3c0) materialized 6 children and preserved 7 ABI args");

    mts::s8::s8a_detour_econ_tooltip_mult(
        reinterpret_cast<void*>(0xD0ULL), &out_dummy, 0xD1ULL, pgs[4].mod_bytes(),
        0xD2ULL, 0xD3ULL, 0xD4ULL, 0xD5ULL);
    check(t_last_tooltip.seen_children == 6 &&
          t_last_tooltip.arg_check == (0xD0ULL ^ 0xD1ULL ^ 0xD2ULL ^ 0xD3ULL ^ 0xD4ULL ^ 0xD5ULL),
          "S8A6 (0x018546c0, r9=mod) materialized 6 children and preserved 8 ABI args");

    mts::s8::s8a_detour_econ_tooltip_add2(
        reinterpret_cast<void*>(0xE0ULL), &out_dummy, reinterpret_cast<void*>(0xE1ULL), 0xE2ULL,
        pgs[5].mod_bytes(), 0xE3ULL, 0xE4ULL, 0xE5ULL, 0xE6ULL);
    check(t_last_tooltip.seen_children == 6 &&
          t_last_tooltip.arg_check == (0xE0ULL ^ 0xE1ULL ^ 0xE2ULL ^ 0xE3ULL ^ 0xE4ULL ^ 0xE5ULL ^ 0xE6ULL),
          "S8A7 (0x01854ad0, arg5=mod) materialized 6 children and preserved 9 ABI args");

    mts::s8::s8a_detour_econ_tooltip_add1(
        reinterpret_cast<void*>(0xF0ULL), &out_dummy, reinterpret_cast<void*>(0xF1ULL), 0xF2ULL,
        pgs[6].mod_bytes(), 0xF3ULL, 0xF4ULL, 0xF5ULL, 0xF6ULL);
    check(t_last_tooltip.seen_children == 6 &&
          t_last_tooltip.arg_check == (0xF0ULL ^ 0xF1ULL ^ 0xF2ULL ^ 0xF3ULL ^ 0xF4ULL ^ 0xF5ULL ^ (0xF6ULL + 1ULL)),
          "S8A8 (0x01854ec0, arg5=mod) materialized 6 children and preserved 9 ABI args");

    // Verify mgr[0x988] was suppressed to 0 during main-thread materialization and restored to 1!
    check(g_observed_mgr_track_during_rebuild.load() == 0u &&
          g_mock_mgr[mts::s8::s8a_rva::kModMgrTrackDirtyOff] == 1u,
          "mgr->m_bTrackDirtyOnAdd suppressed during main-thread materialization and restored to 1");

    // Verify full tree & flat value parity against vanilla for all 7 materialized CPopGroups
    for (uint32_t i = 0; i < 7u; ++i) {
        const bool sim_eq =
            (pgs[i].ids_size() == vans[i].ids_size()) &&
            (pgs[i].vals_size() == vans[i].vals_size()) &&
            (std::memcmp(pgs[i].ids_storage, vans[i].ids_storage,
                         static_cast<size_t>(vans[i].ids_size()) * sizeof(int32_t)) == 0) &&
            (std::memcmp(pgs[i].vals_storage, vans[i].vals_storage,
                         static_cast<size_t>(vans[i].vals_size()) * sizeof(MockModVal16)) == 0);
        const bool ch_eq =
            (pgs[i].children_size() == vans[i].children_size()) &&
            (std::memcmp(pgs[i].children_storage, vans[i].children_storage,
                         static_cast<size_t>(vans[i].children_size()) * sizeof(MockModChild32)) == 0);
        check(sim_eq && ch_eq && pgs[i].track_depth() == 1,
              "materialized CPopGroup matches vanilla m_Ids, m_Vals, and m_Children 100%");
    }

    // Repeat tooltip call on pgs[0] must NOT rebuild again
    const uint64_t clones_before = g_mock_clone_calls.load();
    mts::s8::s8a_detour_mod_get_tooltip(pgs[0].mod_bytes(), &out_dummy, nullptr);
    check(g_mock_clone_calls.load() == clones_before,
          "repeat tooltip call on already-materialized CPopGroup performs 0 extra clones");

    // Test multiplayer OOS mid-tick drift protection on pgs[7]:
    // Mutate pgs[7].sim_bonus_factor while node->m_bDirty == 0, then hover tooltip!
    pgs[7].sim_bonus_factor = 250000LL;
    mts::s8::s8a_detour_mod_single_breakdown(pgs[7].mod_bytes(), &out_dummy, 0, nullptr, 0, 0, 0);
    check(pgs[7].children_size() == 6 &&
          std::memcmp(pgs[7].vals_storage, vans[7].vals_storage,
                      static_cast<size_t>(vans[7].vals_size()) * sizeof(MockModVal16)) == 0,
          "mid-tick tooltip hover materializes m_Children while preserving bit-identical pre-hover m_Vals");

    const auto st = mts::s8::get_s8a_popmod_lazy_stats();
    check(st.tooltip_materialized == 8u &&
          st.tooltip_already_materialized == 1u &&
          st.tooltip_sim_restored == 1u,
          "Suite 4 telemetry counters exact");

    for (uint32_t i = 0; i < 8u; ++i) {
        pgs[i].destroy();
        vans[i].destroy();
    }
    sentinel.destroy();
}

// ============================================================================
// Suite 5: CEntityPool Slot Recycling & >64K Dynamic Capacity Growth (Lesson #4)
// ============================================================================

void test_pool_slot_recycling_and_dynamic_capacity_growth() {
    // 140,000-slot CEntityPool (> 65,536 Lesson #4 threshold!)
    MockEntityPool big_pool{};
    big_pool.init(140000u);
    MockCPopGroup sentinel{};
    sentinel.init(0xFF000000u, 0);

    auto cfg = make_base_harness_cfg(&big_pool, &sentinel);
    mts::s8::s8a_configure_test_harness(cfg);

    // 1. Slot 5 generation 1 -> elided, then recycled as generation 2!
    MockCPopGroup pg_gen1{};
    pg_gen1.init((1u << 24) | 5u, 11);
    big_pool.set_slot(5u, &pg_gen1);
    mts::s8::s8a_detour_rebuild_popgroup_mod(&pg_gen1, pg_gen1.node_bytes());
    check(mts::s8::s8a_is_popgroup_handle_elided_for_test((1u << 24) | 5u), "slot 5 gen 1 elided");

    // Recycle slot 5 to a new CPopGroup (gen 2) that already has children without rebuild
    MockCPopGroup pg_gen2{};
    pg_gen2.init((2u << 24) | 5u, 22);
    mock_orig_rebuild_popgroup_mod(&pg_gen2, pg_gen2.node_bytes());
    big_pool.set_slot(5u, &pg_gen2);

    check(!mts::s8::s8a_is_popgroup_handle_elided_for_test((2u << 24) | 5u),
          "recycled slot 5 gen 2 does NOT inherit gen 1 elided flag");

    int dummy = 0;
    const uint64_t mat_before = mts::s8::get_s8a_popmod_lazy_stats().tooltip_materialized;
    // Querying old freed/reused pg_gen1->mod_bytes() must be safely rejected because pool[5] != &pg_gen1!
    mts::s8::s8a_detour_mod_get_tooltip(pg_gen1.mod_bytes(), &dummy, nullptr);
    // Querying pg_gen2->mod_bytes() must see it is NOT elided (gen mismatch)!
    mts::s8::s8a_detour_mod_get_tooltip(pg_gen2.mod_bytes(), &dummy, nullptr);
    check(mts::s8::get_s8a_popmod_lazy_stats().tooltip_materialized == mat_before,
          "stale mod_addr and recycled slot gen 2 safely skipped without spurious rebuild");

    // 2. High slot index 131,075 (> 65,536) dynamic VirtualAlloc(MEM_COMMIT) test
    MockCPopGroup pg_high{};
    const uint32_t high_slot   = 131075u;
    const uint32_t high_handle = (3u << 24) | high_slot;
    pg_high.init(high_handle, 77);
    big_pool.set_slot(high_slot, &pg_high);

    mts::s8::s8a_detour_rebuild_popgroup_mod(&pg_high, pg_high.node_bytes());
    check(pg_high.children_size() == 0 &&
          mts::s8::s8a_is_popgroup_handle_elided_for_test(high_handle),
          "slot 131,075 (>64K) dynamically committed and elided cleanly");

    mts::s8::s8a_detour_mod_filtered_breakdown(pg_high.mod_bytes(), 1, &dummy, 100000LL, 0, 0, 0);
    check(pg_high.children_size() == 6 &&
          !mts::s8::s8a_is_popgroup_handle_elided_for_test(high_handle),
          "slot 131,075 (>64K) materialized on demand with 6 provenance children");

    pg_gen1.destroy();
    pg_gen2.destroy();
    pg_high.destroy();
    sentinel.destroy();
}

// ============================================================================
// Suite 6: S8A9 (0x0074de30) Leaf/Non-Leaf Parity & S8A10 (0x006ee240) Fixed-Point
// ============================================================================

void test_s8a9_and_s8a10_fast_paths() {
    // 1. Exhaustive 64-bit signed fixed_mul_100000 fast vs ref sweep
    const int64_t edge_vals[] = {
        0LL, 1LL, -1LL, 2LL, -2LL, 99999LL, -99999LL, 100000LL, -100000LL,
        100001LL, -100001LL, 0xb504f332LL, -0xb504f332LL, 0xb504f333LL, -0xb504f333LL,
        0xb504f334LL, -0xb504f334LL, (1LL << 40), -(1LL << 40), (1LL << 52), -(1LL << 52),
        LLONG_MAX, LLONG_MIN + 1LL
    };
    bool all_mul_match = true;
    for (int64_t a : edge_vals) {
        for (int64_t b : edge_vals) {
            // Avoid overflow cases outside 64-bit fixed-point domain when |a|*|b|/100000 > INT64_MAX
            // Note: s8a_fixed_mul_100000_fast only short-circuits unit (100000) and zero (0);
            // for all other pairs it calls s8a_fixed_mul_100000_ref directly!
            const int64_t fast_v = mts::s8::s8a_fixed_mul_100000_fast(a, b);
            const int64_t ref_v  = mts::s8::s8a_fixed_mul_100000_ref(a, b);
            if (fast_v != ref_v) {
                all_mul_match = false;
            }
        }
    }
    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 20000; ++i) {
        rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
        const int64_t a = static_cast<int64_t>(rng * 0x2545F4914F6CDD1DULL) >> 20;
        const int64_t b = (i & 3) == 0 ? 100000LL : ((i & 7) == 1 ? 0LL : (a ^ 0x13579BDFLL));
        if (mts::s8::s8a_fixed_mul_100000_fast(a, b) != mts::s8::s8a_fixed_mul_100000_ref(a, b)) {
            all_mul_match = false;
        }
    }
    check(all_mul_match, "s8a_fixed_mul_100000_fast matches 128-bit reference across 20,529 edge & random pairs");

    // 2. Mock CModifierDef table (stride 0xb0, category mask at +0x9c)
    std::vector<uint8_t> defs_buf(16u * mts::s8::s8a_rva::kModDefStride, 0u);
    auto set_def_cat = [&](int32_t id, uint32_t cat) {
        *reinterpret_cast<uint32_t*>(
            defs_buf.data() + static_cast<size_t>(id) * 0xb0u + 0x9cu) = cat;
    };
    set_def_cat(1, 0x00000010u);
    set_def_cat(2, 0x00000400u);

    MockEntityPool pool{};
    pool.init(16u);
    g_mock_mgr[mts::s8::s8a_rva::kModMgrTrackDirtyOff] = 1u;
    auto cfg = make_base_harness_cfg(&pool, nullptr, defs_buf.data());
    cfg.verify_enabled = true;
    mts::s8::s8a_configure_test_harness(cfg);

    // Build a mock CStaticModifier with embedded CModifier at exact byte offset +0x78
    // (avoiding alignas(16) padding between +0x78 and +0x80!)
    struct MockStaticModifier {
        uint8_t        raw[0x180];
        int32_t        ids_storage[8];
        MockModVal16   vals_storage[8];
        MockModChild32 children_storage[8];

        uint8_t* embedded_mod() noexcept { return raw + 0x78u; }

        void init() noexcept {
            std::memset(this, 0, sizeof(*this));
            uint8_t* m = embedded_mod();
            *reinterpret_cast<int32_t**>(m + 0x10u)        = ids_storage;
            *reinterpret_cast<int32_t*>(m + 0x18u)         = 8;
            *reinterpret_cast<MockModVal16**>(m + 0x38u)   = vals_storage;
            *reinterpret_cast<int32_t*>(m + 0x40u)         = 8;
            *reinterpret_cast<MockModChild32**>(m + 0x90u) = children_storage;
            *reinterpret_cast<int32_t*>(m + 0x98u)         = 8;
            *reinterpret_cast<int32_t*>(m + 0xa8u)         = 1;
            *reinterpret_cast<uint32_t*>(m + 0xacu)        = 0xFFFFFFFFu;
        }
    } static_mod{};
    static_mod.init();
    append_mod_entry(static_mod.embedded_mod(), 1, 50000LL, 100000LL, 0xFFFFFFFFu, nullptr, nullptr);
    append_mod_entry(static_mod.embedded_mod(), 2, 25000LL, 100000LL, 0xFFFFFFFFu, nullptr, nullptr);

    // Build a mock CModifierNode (size 0x168)
    struct alignas(16) MockStandaloneNode {
        uint8_t        raw[0x168];
        int32_t        ids_buf[8];
        MockModVal16   vals_buf[8];
        MockModChild32 ch_buf[8];

        void init(bool is_leaf, uint32_t cat_mask = 0xFFFFFFFFu) {
            std::memset(this, 0, sizeof(*this));
            uint8_t* m = raw + 0x50u;
            *reinterpret_cast<int32_t**>(m + 0x10u)        = ids_buf;
            *reinterpret_cast<int32_t*>(m + 0x18u)         = 8;
            *reinterpret_cast<MockModVal16**>(m + 0x38u)   = vals_buf;
            *reinterpret_cast<int32_t*>(m + 0x40u)         = 8;
            *reinterpret_cast<MockModChild32**>(m + 0x90u) = ch_buf;
            *reinterpret_cast<int32_t*>(m + 0x98u)         = 8;
            *reinterpret_cast<int32_t*>(m + 0xa8u)         = 0;
            *reinterpret_cast<uint32_t*>(m + 0xacu)        = cat_mask; // raw + 0xfc
            *reinterpret_cast<uint32_t*>(raw + 0x138u)     = is_leaf ? 0u : 3u;
        }
    };

    // Case A: Leaf dst_node with track_dirty=1 -> skips imul 0xb0 scan & MarkDirtyChildren!
    MockStandaloneNode leaf_node{};
    leaf_node.init(true, 0xFFFFFFFFu);
    g_mock_mark_dirty_calls.store(0u);
    mts::s8::s8a_detour_add_static_mod_node(leaf_node.raw, &static_mod, 200000LL, 0xFFFFFFFFu);
    check(g_mock_mark_dirty_calls.load() == 0u &&
          leaf_node.vals_buf[0].val == 100000LL &&
          leaf_node.vals_buf[1].val == 50000LL,
          "S8A9 leaf dst skips MarkDirtyChildren and scales values bit-identically");

    // Case B: Non-leaf dst_node with track_dirty=1 -> scans defs (0x10 | 0x400 = 0x410) & calls MarkDirtyChildren!
    MockStandaloneNode parent_node{};
    parent_node.init(false, 0x00000FF0u);
    g_mock_mark_dirty_calls.store(0u);
    g_last_mark_dirty_mask.store(0u);
    mts::s8::s8a_detour_add_static_mod_node(parent_node.raw, &static_mod, 100000LL, 0x00000410u);
    check(g_mock_mark_dirty_calls.load() == 1u &&
          g_last_mark_dirty_mask.load() == 0x00000410u,
          "S8A9 non-leaf dst computes exact category mask and propagates MarkDirtyChildren");

    // Case C: Non-leaf dst_node whose combined mark_mask == 0 -> skips MarkDirtyChildren (verified 0x002d2d30 no-op)!
    g_mock_mark_dirty_calls.store(0u);
    mts::s8::s8a_detour_add_static_mod_node(parent_node.raw, &static_mod, 100000LL, 0x00000001u);
    check(g_mock_mark_dirty_calls.load() == 0u,
          "S8A9 non-leaf dst skips MarkDirtyChildren when combined mark_mask == 0");

    // Case D: S8A10 AddScaledChildEntry unit-scale (100000), zero-mask, and non-unit scale
    MockCModifier dst_mod{};
    dst_mod.init(1);
    void* custom_lbl = reinterpret_cast<void*>(static_cast<uintptr_t>(0x7777ULL));
    MockModChild32 entry{
        static_mod.embedded_mod(),
        150000LL, // 1.5x
        custom_lbl,
        0x0000FF00u,
        1u,
        { 0, 0, 0 }
    };

    // Zero effective mask (`0x0000FF00 & 0x000000FF == 0`) -> fast-skip!
    mts::s8::s8a_detour_add_scaled_child_entry(dst_mod.raw, &entry, nullptr, 100000LL, 0x000000FFu);
    check(dst_mod.vals_size() == 0 && dst_mod.children_size() == 0,
          "S8A10 zero effective mask fast-skip leaves dst_mod untouched");

    // Unit parent_scale (100000) -> 1-cycle scale=150000, forwards &entry->label (`entry + 0x10`)!
    mts::s8::s8a_detour_add_scaled_child_entry(dst_mod.raw, &entry, nullptr, 100000LL, 0xFFFFFFFFu);
    check(dst_mod.vals_size() == 2 &&
          dst_mod.vals_storage[0].val == 75000LL &&
          dst_mod.vals_storage[1].val == 37500LL &&
          dst_mod.children_storage[0].label == &entry.label,
          "S8A10 unit parent_scale fast path computes exact scaled values and forwards entry+0x10 label ptr");

    // Non-unit parent_scale (50000 = 0.5x -> combined = 75000 = 0.75x) with has_label = 0 -> nullptr label!
    entry.has_label = 0u;
    mts::s8::s8a_detour_add_scaled_child_entry(dst_mod.raw, &entry, nullptr, 50000LL, 0xFFFFFFFFu);
    check(dst_mod.vals_storage[0].val == (75000LL + 37500LL) &&
          dst_mod.children_storage[2].label == nullptr,
          "S8A10 non-unit parent_scale 128-bit mul & null label forwarding exact");

    const auto st = mts::s8::get_s8a_popmod_lazy_stats();
    check(st.verify_mismatches == 0u &&
          st.add_static_leaf_skips == 1u &&
          st.add_scaled_zero_mask_skips == 1u &&
          st.add_scaled_unit_scale_hits == 1u &&
          st.add_scaled_full_mul_calls == 1u,
          "S8A9 & S8A10 telemetry and shadow verification report 0 mismatches");
}

// ============================================================================
// Suite 7: Live Machine-Code Detour Round-Trip, Env Gating & Standalone JSON
// ============================================================================

#pragma optimize("", off)
__declspec(noinline) int __fastcall dummy_detour_target(int a, int b) {
    volatile int x = a + 11;
    volatile int y = b + 23;
    return x + y;
}
#pragma optimize("", on)

using DummyFn = int (__fastcall*)(int, int);
DummyFn g_orig_dummy = nullptr;

int __fastcall dummy_detour_hook(int a, int b) {
    return g_orig_dummy(a, b) + 1000;
}

void test_detour_engine_env_gating_and_json() {
    // 1. Live machine-code detour round-trip via hook.cpp
    const auto* target_bytes = reinterpret_cast<const uint8_t*>(&dummy_detour_target);
    uint8_t sig[12] = {};
    std::memcpy(sig, target_bytes, 12u);

    const bool ok_hook = mts::mts_install_detour(
        "test_s8a_dummy",
        reinterpret_cast<uintptr_t>(&dummy_detour_target),
        reinterpret_cast<void*>(&dummy_detour_hook),
        reinterpret_cast<void**>(&g_orig_dummy),
        sig,
        12u);
    check(ok_hook && dummy_detour_target(3, 4) == (3 + 11 + 4 + 23 + 1000),
          "live x64 detour installation and trampoline execution succeeded");
    mts::mts_uninstall_all_detours();
    check(dummy_detour_target(3, 4) == (3 + 11 + 4 + 23),
          "mts_uninstall_all_detours cleanly restored stolen prologue bytes");

    // 2. Test MTS_OPT_S8A_POPMOD_LAZY=0 env gating & exe_base=0 safe pass-through
    SetEnvironmentVariableW(L"MTS_OPT_S8A_POPMOD_LAZY", L"0");
    mts::MtContext ctx{};
    ctx.exe_base = 0x140000000ULL;
    const mts::OptModuleResult r_off = mts::s8::init_s8a_popmod_lazy(ctx);
    check(!r_off.enabled && !r_off.installed && r_off.hooks_ok == 0u,
          "MTS_OPT_S8A_POPMOD_LAZY=0 disables S8A with 0 hooks");
    SetEnvironmentVariableW(L"MTS_OPT_S8A_POPMOD_LAZY", nullptr);

    ctx.exe_base = 0u;
    const mts::OptModuleResult r_zero = mts::s8::init_s8a_popmod_lazy(ctx);
    check(!r_zero.enabled && !r_zero.installed && r_zero.hooks_ok == 0u,
          "exe_base == 0 safely passes through with 0 hooks");

    // 3. Standalone `{ ... }` JSON serialization contract for s8-umbrella
    char json_buf[4096] = {};
    size_t pos = 0;
    mts::s8::append_s8a_popmod_lazy_json(json_buf, sizeof(json_buf), &pos);
    check(pos > 32u && json_buf[0] == '{' && json_buf[pos - 1u] == '}',
          "append_s8a_popmod_lazy_json emits a standalone {...} JSON object");
    check(std::strstr(json_buf, "\"rebuild_elided\":") != nullptr &&
          std::strstr(json_buf, "\"tooltip_materialized\":") != nullptr &&
          std::strstr(json_buf, "\"add_static_leaf_skips\":") != nullptr &&
          std::strstr(json_buf, "\"add_scaled_unit_scale_hits\":") != nullptr &&
          std::strstr(json_buf, "\"verify_mismatches\":") != nullptr,
          "append_s8a_popmod_lazy_json includes all Stage 8A telemetry keys");
}

// ============================================================================
// Suite 8: 16-Thread Concurrent Rebuild + Tooltip Materialization Stress Test
// ============================================================================

struct StressSharedState {
    static constexpr uint32_t kNumPgs = 128u;
    MockEntityPool   pool;
    MockCPopGroup    sentinel;
    MockCPopGroup    pgs[kNumPgs];
    MockCPopGroup    expected[kNumPgs];
    std::atomic<int> start_flag{ 0 };
    std::atomic<int> failures{ 0 };
};

struct StressWorkerArg {
    StressSharedState* state;
    uint32_t           worker_id;
};

DWORD WINAPI stress_worker_proc(LPVOID param) {
    const auto* arg = static_cast<const StressWorkerArg*>(param);
    auto* S = arg->state;
    const uint32_t wid = arg->worker_id;
    while (S->start_flag.load(std::memory_order_acquire) == 0) {
        YieldProcessor();
    }

    MockCModifier local_stack_mod{};
    local_stack_mod.init(1);
    int dummy_out = 0;

    // Per-worker xorshift64* PRNG so all 16 threads collide uniformly across all 128 CPopGroups
    // (avoiding Windows TID % 4 == 0 parity aliasing!)
    uint64_t rng = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(wid + 1u) * 0xBF58476D1CE4E5B9ULL);

    for (uint32_t iter = 0; iter < 500u; ++iter) {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        const uint64_t r   = rng * 0x2545F4914F6CDD1DULL;
        const uint32_t idx = static_cast<uint32_t>(r & (StressSharedState::kNumPgs - 1u));
        const bool do_rebuild = ((r >> 16) & 3ULL) != 0ULL;
        MockCPopGroup& pg  = S->pgs[idx];

        if (do_rebuild) {
            // Simulate CModifierNode::EnsureUpdated (0x002d26e0): lock node SRWLOCK,
            // Clear(mod, fl) via vfn[13], then invoke RebuildModifierNode (0x00740700).
            AcquireSRWLockExclusive(pg.srw_lock());
            mock_clear_mod(pg.mod_bytes(), nullptr);
            mts::s8::s8a_detour_rebuild_popgroup_mod(&pg, pg.node_bytes());
            if (pg.track_depth() != 1) {
                S->failures.fetch_add(1, std::memory_order_relaxed);
            }
            if (pg.vals_size() != S->expected[idx].vals_size() ||
                std::memcmp(pg.vals_storage, S->expected[idx].vals_storage,
                            static_cast<size_t>(pg.vals_size()) * sizeof(MockModVal16)) != 0)
            {
                S->failures.fetch_add(1, std::memory_order_relaxed);
            }
            ReleaseSRWLockExclusive(pg.srw_lock());
        } else {
            // Concurrent UI / breakdown tooltip read (acquires node CS internally on materialization)
            switch (iter % 7u) {
                case 0: mts::s8::s8a_detour_mod_get_tooltip(pg.mod_bytes(), &dummy_out, nullptr); break;
                case 1: mts::s8::s8a_detour_mod_single_breakdown(pg.mod_bytes(), &dummy_out, 1, nullptr, 0, 0, 0); break;
                case 2: mts::s8::s8a_detour_mod_entry_breakdown(pg.mod_bytes(), &dummy_out, 1, 100000, 0, 0); break;
                case 3: mts::s8::s8a_detour_mod_filtered_breakdown(pg.mod_bytes(), 1, &dummy_out, 100000, 0, 0, 0); break;
                case 4: mts::s8::s8a_detour_econ_tooltip_mult(nullptr, &dummy_out, 0, pg.mod_bytes(), 0, 0, 0, 0); break;
                case 5: mts::s8::s8a_detour_econ_tooltip_add2(nullptr, &dummy_out, nullptr, 0, pg.mod_bytes(), 0, 0, 0, 0); break;
                default: mts::s8::s8a_detour_econ_tooltip_add1(nullptr, &dummy_out, nullptr, 0, pg.mod_bytes(), 0, 0, 0, 0); break;
            }
            // Also interleave non-PopGroup stack CModifier* queries
            mts::s8::s8a_detour_mod_get_tooltip(local_stack_mod.raw, &dummy_out, nullptr);
        }
    }
    return 0;
}

void test_16_thread_concurrent_stress() {
    auto* S = new StressSharedState();
    S->pool.init(256u);
    S->sentinel.init(0xFF000000u, 0);

    for (uint32_t i = 0; i < StressSharedState::kNumPgs; ++i) {
        const uint32_t h = (1u << 24) | i;
        S->pgs[i].init(h, static_cast<int32_t>(50 + i * 3));
        S->expected[i].init(h, static_cast<int32_t>(50 + i * 3));
        mock_orig_rebuild_popgroup_mod(&S->expected[i], S->expected[i].node_bytes());
        S->pool.set_slot(i, &S->pgs[i]);
    }

    auto cfg = make_base_harness_cfg(&S->pool, &S->sentinel);
    cfg.verify_enabled = true;
    cfg.main_thread_id = 0u; // multi-threaded stress: workers & readers run concurrently
    mts::s8::s8a_configure_test_harness(cfg);

    // Seed initial elided state across all 128 CPopGroups (mirrors post-load CModifierNodeManager::Update)
    for (uint32_t i = 0; i < StressSharedState::kNumPgs; ++i) {
        mts::s8::s8a_detour_rebuild_popgroup_mod(&S->pgs[i], S->pgs[i].node_bytes());
    }

    constexpr int kThreads = 16;
    HANDLE threads[kThreads] = {};
    StressWorkerArg worker_args[kThreads] = {};
    for (int t = 0; t < kThreads; ++t) {
        worker_args[t] = StressWorkerArg{ S, static_cast<uint32_t>(t) };
        threads[t] = CreateThread(nullptr, 0, &stress_worker_proc, &worker_args[t], 0, nullptr);
    }
    S->start_flag.store(1, std::memory_order_release);
    WaitForMultipleObjects(kThreads, threads, TRUE, INFINITE);
    for (int t = 0; t < kThreads; ++t) {
        CloseHandle(threads[t]);
    }

    const auto st = mts::s8::get_s8a_popmod_lazy_stats();
    check(S->failures.load() == 0, "16-thread stress: 0 simulation or track_depth failures");
    check(st.verify_mismatches == 0u && st.verify_checks > 1000u,
          "16-thread stress: >1000 live shadow checks with 0 verify_mismatches");
    check(st.fast_teb_tls, "Win64 fast TEB gs:[0x1480 + tls_idx*8] active with 0 hot-path RFO");
    check(st.rebuild_elided > 1000u && st.tooltip_materialized > 100u,
          "16-thread stress: concurrent elisions and materializations aggregated accurately");

    // Final sweep: materialize every remaining CPopGroup and confirm 100% full provenance parity
    int dummy_out = 0;
    bool all_final_ok = true;
    for (uint32_t i = 0; i < StressSharedState::kNumPgs; ++i) {
        mts::s8::s8a_detour_mod_single_breakdown(S->pgs[i].mod_bytes(), &dummy_out, 0, nullptr, 0, 0, 0);
        if (S->pgs[i].children_size() != 6 ||
            S->pgs[i].track_depth() != 1 ||
            std::memcmp(S->pgs[i].vals_storage, S->expected[i].vals_storage,
                        static_cast<size_t>(S->expected[i].vals_size()) * sizeof(MockModVal16)) != 0 ||
            std::memcmp(S->pgs[i].children_storage, S->expected[i].children_storage,
                        6u * sizeof(MockModChild32)) != 0)
        {
            all_final_ok = false;
        }
        S->pgs[i].destroy();
        S->expected[i].destroy();
    }
    S->sentinel.destroy();
    check(all_final_ok, "16-thread stress: final post-stress materialization 100% bit-exact across all 128 CPopGroups");

    mts::s8::s8a_reset_test_harness();
    mts::s8::shutdown_s8a_popmod_lazy(false);
    delete S;
}

} // namespace

int main() {
    std::printf("=== Stage 8A (opt_s8a_popmod_lazy) Unit & Stress Test Suite ===\n");

    test_verify_table_and_live_pe64();
    test_simulation_parity_and_track_depth_at_rest();
    test_arbitrary_non_popgroup_pointers_memory_safety();
    test_on_demand_materialization_all_7_readers();
    test_pool_slot_recycling_and_dynamic_capacity_growth();
    test_s8a9_and_s8a10_fast_paths();
    test_detour_engine_env_gating_and_json();
    test_16_thread_concurrent_stress();

    std::printf("[test_s8a_popmod_lazy] Passed: %d | Failed: %d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
