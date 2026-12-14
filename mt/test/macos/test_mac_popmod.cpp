// ============================================================================
// Stage M3A Unit & Fuzz Test Suite: test_mac_popmod.cpp
// Exhaustively verifies:
//   1. 4x2 Unrolled ARM NEON single-ID & single-pass dual-ID scans across
//      lengths 0..131, all 4-byte alignments, duplicates, and id_a == id_b.
//   2. ShipModDualLookup (0x01344638) & ModifierValueLookup (0x00d81b30):
//      FNV-1a Robin-Hood probe chains, end_ptr 0x25F sentinel, 0x20 [0,100000]
//      clamping, and 10,000-trial fuzz parity under MTS_POPMOD_VERIFY=1.
//   3. CFixedPoint mul/sdiv parity, NEON AddEntryUnscaled / AddEntryScaled /
//      AddModifier(notrack), 64B NEON CopyScaled de-interleave, devirtualized
//      Clear + LSE pooled FIFO freelist, and leaf dirty-scan elision.
//   4. Stage 8A Lazy Pop-Modifier Tree: all-or-nothing 12/12 reader gate,
//      AAPCS64 X8 sret + X0..X7 + D0..D7 + stack-arg preservation across all
//      12 naked assembly thunks, mid-tick drift snapshot restore, parent
//      AddModifier auto-materialization, 8-thread M1 Pro stress test, and
//      read-only Mach-O signature verification against local Stellaris binary.
// ============================================================================

#include "../../src/macos/opt_mac_popmod.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <pthread.h>
#include <thread>
#include <vector>

#if defined(__APPLE__)
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#endif

// Weak fallbacks for standalone compilation (`clang++ opt_mac_popmod.cpp test_mac_popmod.cpp`).
// Overridden automatically by strong definitions in `mac_config.cpp` under `build_macos.sh --test`.
namespace mts::mac {

__attribute__((weak)) bool mac_env_bool(const char* name, bool default_val) {
    if (!name) {
        return default_val;
    }
    const char* v = std::getenv(name);
    if (!v || !v[0]) {
        return default_val;
    }
    if (v[0] == '1' || v[0] == 't' || v[0] == 'T' || v[0] == 'y' || v[0] == 'Y') {
        return true;
    }
    if (v[0] == '0' || v[0] == 'f' || v[0] == 'F' || v[0] == 'n' || v[0] == 'N') {
        return false;
    }
    return default_val;
}

__attribute__((weak)) int mac_env_int(const char* name, int default_val) {
    if (!name) {
        return default_val;
    }
    const char* v = std::getenv(name);
    if (!v || !v[0]) {
        return default_val;
    }
    char* endp = nullptr;
    const long parsed = std::strtol(v, &endp, 10);
    return (endp && endp != v) ? static_cast<int>(parsed) : default_val;
}

} // namespace mts::mac

namespace {

using namespace mts::mac;
using namespace mts::mac::popmod;

int g_tests_passed = 0;
int g_tests_failed = 0;

#define TEST_ASSERT(cond, msg)                                                        \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
            ++g_tests_failed;                                                         \
            return false;                                                             \
        }                                                                             \
    } while (0)

#define RUN_SUITE(fn)                                                                 \
    do {                                                                              \
        std::printf("[RUN ] %s ...\n", #fn);                                          \
        std::fflush(stdout);                                                          \
        if (fn()) {                                                                   \
            ++g_tests_passed;                                                         \
            std::printf("[PASS] %s\n", #fn);                                          \
            std::fflush(stdout);                                                      \
        } else {                                                                      \
            std::fprintf(stderr, "[FAIL] %s\n", #fn);                                 \
            std::fflush(stderr);                                                      \
        }                                                                             \
    } while (0)

// Deterministic SplitMix64 PRNG for reproducible exhaustive fuzzing
struct Rng64 {
    uint64_t state;
    explicit Rng64(uint64_t seed = 0x9E3779B97F4A7C15ULL) : state(seed) {}
    uint64_t next() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    int32_t range_i32(int32_t lo, int32_t hi) noexcept {
        return lo + static_cast<int32_t>(next() % static_cast<uint64_t>(hi - lo + 1));
    }
};

// ============================================================================
// Mock arm64 Engine Structures Matching Exact Disassembled Offsets
// ============================================================================

struct alignas(8) MockModEntry16 {
    int64_t  val;
    int32_t  id;
    uint32_t pad;
};
static_assert(sizeof(MockModEntry16) == 16u, "MockModEntry16 size");

struct alignas(8) MockModChild32 {
    void*    mod;
    int64_t  scale;
    void*    label;
    uint32_t mask;
    uint8_t  has_label;
    uint8_t  pad[3];
};
static_assert(sizeof(MockModChild32) == 32u, "MockModChild32 size");

struct MockRefString {
    void**               vtbl;
    std::atomic<int32_t> refcount{1};
    const char*          text = "";
};

void mock_refstr_release(void* self_ptr) {
    auto* s = static_cast<MockRefString*>(self_ptr);
    s->refcount.fetch_sub(1, std::memory_order_acq_rel);
}

void* mock_refstr_addref(void* self_ptr) {
    auto* s = static_cast<MockRefString*>(self_ptr);
    s->refcount.fetch_add(1, std::memory_order_acq_rel);
    return s;
}

void* g_refstr_vtbl[2] = {
    reinterpret_cast<void*>(&mock_refstr_release),
    reinterpret_cast<void*>(&mock_refstr_addref),
};

MockRefString g_empty_refstr{g_refstr_vtbl, {1000}, ""};

// Exact 0xC0 (192 B) arm64 CModifier / CPooledModifier mock (8B aligned when embedded at +0x30 / +0x48)
struct alignas(8) MockArm64Modifier {
    uint8_t raw[0xC0];

    int32_t*&        ids_data() noexcept       { return *reinterpret_cast<int32_t**>(raw + kModIdsDataOff); }
    const int32_t*   ids_data() const noexcept { return *reinterpret_cast<const int32_t* const*>(raw + kModIdsDataOff); }
    int32_t&         ids_cap() noexcept        { return *reinterpret_cast<int32_t*>(raw + kModIdsCapOff); }
    int32_t&         ids_size() noexcept       { return *reinterpret_cast<int32_t*>(raw + kModIdsSizeOff); }
    int32_t          ids_size() const noexcept { return *reinterpret_cast<const int32_t*>(raw + kModIdsSizeOff); }

    MockModEntry16*& vals_data() noexcept      { return *reinterpret_cast<MockModEntry16**>(raw + kModValsDataOff); }
    const MockModEntry16* vals_data() const noexcept {
        return *reinterpret_cast<const MockModEntry16* const*>(raw + kModValsDataOff);
    }
    int32_t&         vals_cap() noexcept       { return *reinterpret_cast<int32_t*>(raw + kModValsCapOff); }
    int32_t&         vals_size() noexcept      { return *reinterpret_cast<int32_t*>(raw + kModValsSizeOff); }
    int32_t          vals_size() const noexcept { return *reinterpret_cast<const int32_t*>(raw + kModValsSizeOff); }

    MockModChild32*& children_data() noexcept  { return *reinterpret_cast<MockModChild32**>(raw + kModChildrenDataOff); }
    int32_t&         children_cap() noexcept   { return *reinterpret_cast<int32_t*>(raw + kModChildrenCapOff); }
    int32_t&         children_size() noexcept  { return *reinterpret_cast<int32_t*>(raw + kModChildrenSizeOff); }
    int32_t          children_size() const noexcept { return *reinterpret_cast<const int32_t*>(raw + kModChildrenSizeOff); }

    void*&           name_ptr() noexcept       { return *reinterpret_cast<void**>(raw + kModNamePtrOff); }
    int32_t&         track_depth() noexcept    { return *reinterpret_cast<int32_t*>(raw + kModTrackDepthOff); }
    uint32_t&        cat_mask() noexcept       { return *reinterpret_cast<uint32_t*>(raw + kModCategoryMaskOff); }
    uint8_t&         active_flag() noexcept    { return raw[kModActiveFlagOff]; }
    int32_t&         refcount() noexcept       { return *reinterpret_cast<int32_t*>(raw + kPooledModRefCountOff); }
    void*&           freelist_next() noexcept  { return *reinterpret_cast<void**>(raw + kPooledModNextOff); }
};

uint32_t mock_mod_is_empty(const void* mod_ptr) {
    const auto* m = static_cast<const uint8_t*>(mod_ptr);
    return (*reinterpret_cast<const int32_t*>(m + kModValsSizeOff) == 0) ? 1u : 0u;
}

void mock_mod_noop_release(void*, void*) {}

void mock_mod_clear_ref(void* mod_ptr, void* fl_ptr);

void mock_mod_pooled_release(void* mod_ptr, void* fl_ptr) {
    auto* m  = static_cast<uint8_t*>(mod_ptr);
    auto* fl = static_cast<uint8_t*>(fl_ptr);
    auto* rc = reinterpret_cast<std::atomic<int32_t>*>(m + kPooledModRefCountOff);
    if (rc->fetch_sub(1, std::memory_order_acq_rel) == 1) {
        *reinterpret_cast<void**>(m + kPooledModNextOff) = nullptr;
        void* head = *reinterpret_cast<void* const*>(fl + 0x00u);
        void* tail = *reinterpret_cast<void* const*>(fl + 0x08u);
        if (!head) {
            *reinterpret_cast<void**>(fl + 0x00u) = m;
        } else {
            *reinterpret_cast<void**>(static_cast<uint8_t*>(tail) + kPooledModNextOff) = m;
        }
        *reinterpret_cast<void**>(fl + 0x08u) = m;
        mock_mod_clear_ref(mod_ptr, fl_ptr);
    }
}

void mock_mod_reserve(void* mod_ptr, int32_t req_cap, int32_t req_child_cap) {
    auto* m = reinterpret_cast<MockArm64Modifier*>(mod_ptr);
    if (m->vals_cap() < req_cap) {
        int32_t new_cap = static_cast<int32_t>(static_cast<float>(m->vals_cap()) * 1.5f);
        if (new_cap < req_cap) {
            new_cap = req_cap;
        }
        auto* nb = static_cast<MockModEntry16*>(std::calloc(static_cast<size_t>(new_cap), sizeof(MockModEntry16)));
        if (m->vals_size() > 0 && m->vals_data()) {
            std::memcpy(nb, m->vals_data(), static_cast<size_t>(m->vals_size()) * sizeof(MockModEntry16));
        }
        if (reinterpret_cast<uint8_t*>(m->vals_data()) != m->raw + kModValsSboOff) {
            std::free(m->vals_data());
        }
        m->vals_data() = nb;
        m->vals_cap()  = new_cap;
    }
    if (m->ids_cap() < req_cap) {
        int32_t new_cap = static_cast<int32_t>(static_cast<float>(m->ids_cap()) * 1.5f);
        if (new_cap < req_cap) {
            new_cap = req_cap;
        }
        auto* nb = static_cast<int32_t*>(std::calloc(static_cast<size_t>(new_cap), sizeof(int32_t)));
        if (m->ids_size() > 0 && m->ids_data()) {
            std::memcpy(nb, m->ids_data(), static_cast<size_t>(m->ids_size()) * sizeof(int32_t));
        }
        if (reinterpret_cast<uint8_t*>(m->ids_data()) != m->raw + kModIdsSboOff) {
            std::free(m->ids_data());
        }
        m->ids_data() = nb;
        m->ids_cap()  = new_cap;
    }
    if (m->children_cap() < req_child_cap) {
        int32_t new_cap = static_cast<int32_t>(static_cast<float>(m->children_cap()) * 1.5f);
        if (new_cap < req_child_cap) {
            new_cap = req_child_cap;
        }
        auto* nb = static_cast<MockModChild32*>(std::calloc(static_cast<size_t>(new_cap), sizeof(MockModChild32)));
        if (m->children_size() > 0 && m->children_data()) {
            std::memcpy(nb, m->children_data(), static_cast<size_t>(m->children_size()) * sizeof(MockModChild32));
        }
        std::free(m->children_data());
        m->children_data() = nb;
        m->children_cap()  = new_cap;
    }
}

void mock_mod_clear_ref(void* mod_ptr, void* fl_ptr) {
    auto* m = reinterpret_cast<MockArm64Modifier*>(mod_ptr);
    const int32_t nc = m->children_size();
    for (int32_t i = 0; i < nc; ++i) {
        void* cm = m->children_data()[i].mod;
        if (cm) {
            void** vt = *reinterpret_cast<void***>(cm);
            reinterpret_cast<void (*)(void*, void*)>(vt[kModVfnRelease])(cm, fl_ptr);
        }
    }
    for (int32_t i = 0; i < nc; ++i) {
        void* lbl = m->children_data()[i].label;
        if (lbl && lbl != &g_empty_refstr) {
            void** vt = *reinterpret_cast<void***>(lbl);
            reinterpret_cast<void (*)(void*)>(vt[0])(lbl);
        }
    }
    m->children_size() = 0;
    m->ids_size()      = 0;
    m->vals_size()     = 0;
}

void* mock_base_mod_clone(const void* src_ptr, void* fl_ptr);

void* g_base_mod_vtbl[24]   = {};
void* g_pooled_mod_vtbl[24] = {};

void init_mock_mod(MockArm64Modifier* m, bool pooled = false) {
    std::memset(m->raw, 0, sizeof(m->raw));
    *reinterpret_cast<void***>(m->raw) = pooled ? g_pooled_mod_vtbl : g_base_mod_vtbl;
    m->ids_data()      = reinterpret_cast<int32_t*>(m->raw + kModIdsSboOff);
    m->ids_cap()       = 4;
    m->ids_size()      = 0;
    m->vals_data()     = reinterpret_cast<MockModEntry16*>(m->raw + kModValsSboOff);
    m->vals_cap()      = 4;
    m->vals_size()     = 0;
    m->children_data() = nullptr;
    m->children_cap()  = 0;
    m->children_size() = 0;
    m->name_ptr()      = &g_empty_refstr;
    m->track_depth()   = 1;
    m->cat_mask()      = 0xFFFFFFFFu;
    m->active_flag()   = 1u;
    m->refcount()      = pooled ? 1 : 0;
    m->freelist_next() = nullptr;
}

void destroy_mock_mod(MockArm64Modifier* m) {
    if (m->ids_data() && reinterpret_cast<uint8_t*>(m->ids_data()) != m->raw + kModIdsSboOff) {
        std::free(m->ids_data());
    }
    if (m->vals_data() && reinterpret_cast<uint8_t*>(m->vals_data()) != m->raw + kModValsSboOff) {
        std::free(m->vals_data());
    }
    std::free(m->children_data());
    m->ids_data()      = nullptr;
    m->vals_data()     = nullptr;
    m->children_data() = nullptr;
}

// Global mock CModifierDef table (1024 entries * 0x98 = 152 B stride)
constexpr int32_t kNumMockDefs = 1024;
alignas(64) uint8_t g_mock_defs[kNumMockDefs * kModDefStride];
alignas(64) uint8_t g_mock_mgr[0xA00];

void set_mock_def(int32_t id, uint32_t cat_mask, uint32_t flags) {
    uint8_t* d = g_mock_defs + static_cast<size_t>(id) * kModDefStride;
    *reinterpret_cast<uint32_t*>(d + kModDefCatMaskOff) = cat_mask;
    *reinterpret_cast<uint32_t*>(d + kModDefFlagsOff)   = flags;
}

// Exact scalar reference implementations of Stellaris v4.6.2 arm64 functions
int64_t ref_mod_value_lookup(const void* mod_ptr, int32_t mod_id) {
    const auto* m = static_cast<const uint8_t*>(mod_ptr);
    const int32_t n = *reinterpret_cast<const int32_t*>(m + kModIdsSizeOff);
    if (n < 1) {
        return 0;
    }
    const int32_t* ids = *reinterpret_cast<const int32_t* const*>(m + kModIdsDataOff);
    for (int32_t i = 0; i < n; ++i) {
        if (ids[i] == mod_id) {
            const auto* vals = *reinterpret_cast<const MockModEntry16* const*>(m + kModValsDataOff);
            int64_t v = vals[i].val;
            const uint8_t flg = g_mock_defs[static_cast<int64_t>(mod_id) * kModDefStride + kModDefFlagsOff];
            if (flg & 0x20u) {
                if (v < 0) v = 0;
                else if (v > 100000) v = 100000;
            }
            return v;
        }
    }
    return 0;
}

int64_t ref_ship_dual_lookup(const void* ship_ptr, const void* mod_ptr, int32_t mod_id) {
    const int64_t flat_v  = ref_mod_value_lookup(mod_ptr, mod_id);
    const int32_t mult_id = ship_lookup_mult_mod_id(ship_ptr, mod_id);
    const int64_t mult_v  = ref_mod_value_lookup(mod_ptr, mult_id);
    return static_cast<int64_t>(static_cast<uint64_t>(mult_v) + static_cast<uint64_t>(flat_v));
}

void ref_add_entry_unscaled(void* dst_ptr, const void* entry_ptr) {
    auto* m = reinterpret_cast<MockArm64Modifier*>(dst_ptr);
    const auto* e = static_cast<const MockModEntry16*>(entry_ptr);
    uint8_t* def = g_mock_defs + static_cast<int64_t>(e->id) * kModDefStride;
    if ((*reinterpret_cast<const uint32_t*>(def + kModDefCatMaskOff) & m->cat_mask()) == 0u) {
        return;
    }
    const int32_t n = m->ids_size();
    for (int32_t i = 0; i < n; ++i) {
        if (m->ids_data()[i] == e->id) {
            m->vals_data()[i].val = static_cast<int64_t>(
                static_cast<uint64_t>(m->vals_data()[i].val) + static_cast<uint64_t>(e->val));
            return;
        }
    }
    if (n == m->ids_cap() || m->vals_size() == m->vals_cap()) {
        mock_mod_reserve(dst_ptr, n + 1, 0);
    }
    m->ids_data()[n]  = e->id;
    m->ids_size()     = n + 1;
    m->vals_data()[n] = {e->val, e->id, 0u};
    m->vals_size()    = n + 1;
    *reinterpret_cast<uint32_t*>(def + kModDefFlagsOff) |= kModDefUsedFlag;
}

void ref_add_entry_scaled(void* dst_ptr, const void* entry_ptr, int64_t scale) {
    const auto* e = static_cast<const MockModEntry16*>(entry_ptr);
    MockModEntry16 tmp{cfixed_mul_100000(e->val, scale), e->id, 0u};
    auto* m = reinterpret_cast<MockArm64Modifier*>(dst_ptr);
    uint8_t* def = g_mock_defs + static_cast<int64_t>(e->id) * kModDefStride;
    if ((*reinterpret_cast<const uint32_t*>(def + kModDefCatMaskOff) & m->cat_mask()) == 0u) {
        return;
    }
    ref_add_entry_unscaled(dst_ptr, &tmp);
}

void ref_copy_scaled(void* dst_ptr, const void* src_ptr, int64_t scale, uint32_t inc_mask, uint32_t exc_mask) {
    auto* dst = reinterpret_cast<MockArm64Modifier*>(dst_ptr);
    const auto* src = reinterpret_cast<const MockArm64Modifier*>(src_ptr);
    dst->active_flag() = src->raw[kModActiveFlagOff];
    dst->track_depth() = *reinterpret_cast<const int32_t*>(src->raw + kModTrackDepthOff);
    void* sname = *reinterpret_cast<void* const*>(src->raw + kModNamePtrOff);
    void* dname = dst->name_ptr();
    if (sname != dname && sname && dname) {
        void* added = mock_refstr_addref(sname);
        mock_refstr_release(dname);
        dst->name_ptr() = added;
    }
    dst->cat_mask() = *reinterpret_cast<const uint32_t*>(src->raw + kModCategoryMaskOff);
    const int32_t n = src->vals_size();
    dst->ids_size()  = 0;
    dst->vals_size() = 0;
    if (dst->ids_cap() < n || dst->vals_cap() < n) {
        mock_mod_reserve(dst_ptr, n, 0);
    }
    int32_t out = 0;
    for (int32_t k = 0; k < n; ++k) {
        const MockModEntry16 e = src->vals_data()[k];
        const uint32_t cat = *reinterpret_cast<const uint32_t*>(
            g_mock_defs + static_cast<int64_t>(e.id) * kModDefStride + kModDefCatMaskOff);
        if ((cat & inc_mask) == 0u || (cat & exc_mask) != 0u) {
            continue;
        }
        dst->ids_data()[out]  = e.id;
        dst->vals_data()[out] = {
            (scale == kFixedScale) ? e.val : cfixed_mul_100000(e.val, scale),
            e.id,
            e.pad
        };
        ++out;
    }
    dst->ids_size()  = out;
    dst->vals_size() = out;
}

std::vector<MockArm64Modifier*> g_allocated_pooled_mods;
pthread_mutex_t g_pool_alloc_mtx = PTHREAD_MUTEX_INITIALIZER;

void* mock_base_mod_clone(const void* src_ptr, void* fl_ptr) {
    auto* fl = static_cast<uint8_t*>(fl_ptr);
    MockArm64Modifier* cloned = nullptr;
    if (fl && *reinterpret_cast<void**>(fl) != nullptr) {
        auto* raw = static_cast<uint8_t*>(*reinterpret_cast<void**>(fl));
        void* next = *reinterpret_cast<void**>(raw + kPooledModNextOff);
        *reinterpret_cast<void**>(fl) = next;
        if (!next) {
            *reinterpret_cast<void**>(fl + 8u) = nullptr;
        }
        cloned = reinterpret_cast<MockArm64Modifier*>(raw);
        cloned->refcount()      = 1;
        cloned->freelist_next() = nullptr;
    } else {
        cloned = new MockArm64Modifier();
        init_mock_mod(cloned, true);
        pthread_mutex_lock(&g_pool_alloc_mtx);
        g_allocated_pooled_mods.push_back(cloned);
        pthread_mutex_unlock(&g_pool_alloc_mtx);
    }
    detour_copy_scaled(cloned, src_ptr, kFixedScale, 0xFFFFFFFFu, 0u);
    return cloned;
}

void ref_add_modifier(
    void* dst_ptr,
    const void* src_ptr,
    void* fl_ptr,
    int64_t scale,
    uint32_t inc_mask,
    uint32_t exc_mask,
    const void* label_override)
{
    auto* dst = reinterpret_cast<MockArm64Modifier*>(dst_ptr);
    const auto* src = reinterpret_cast<const MockArm64Modifier*>(src_ptr);
    if (src->vals_size() == 0) {
        return;
    }
    const uint32_t eff_inc = dst->cat_mask() & inc_mask;
    bool any_added = false;
    for (int32_t k = 0; k < src->vals_size(); ++k) {
        const MockModEntry16& e = src->vals_data()[k];
        const uint32_t cat = *reinterpret_cast<const uint32_t*>(
            g_mock_defs + static_cast<int64_t>(e.id) * kModDefStride + kModDefCatMaskOff);
        if ((cat & eff_inc) == 0u || (cat & exc_mask) != 0u) {
            continue;
        }
        if (scale == kFixedScale) {
            detour_add_entry_unscaled(dst_ptr, &e);
        } else {
            detour_add_entry_scaled(dst_ptr, &e, scale);
        }
        any_added = true;
    }
    if (dst->track_depth() >= 1 && any_added) {
        const int32_t nc = dst->children_size();
        if (nc == dst->children_cap()) {
            mock_mod_reserve(dst_ptr, dst->vals_cap(), nc + 1);
        }
        void* cloned = mock_base_mod_clone(src_ptr, fl_ptr);
        void* lbl = &g_empty_refstr;
        uint8_t has_lbl = 0u;
        if (label_override) {
            void* lo = *reinterpret_cast<void* const*>(label_override);
            if (lo) {
                lbl = mock_refstr_addref(lo);
                has_lbl = 1u;
            }
        }
        dst->children_data()[nc] = {cloned, scale, lbl, eff_inc & ~exc_mask, has_lbl, {0, 0, 0}};
        dst->children_size() = nc + 1;
    }
}

void init_mock_vtables() {
    g_base_mod_vtbl[kModVfnIsEmpty]   = reinterpret_cast<void*>(&mock_mod_is_empty);
    g_base_mod_vtbl[kModVfnClone]     = reinterpret_cast<void*>(&mock_base_mod_clone);
    g_base_mod_vtbl[kModVfnRelease]   = reinterpret_cast<void*>(&mock_mod_noop_release);
    g_base_mod_vtbl[kModVfnClear]     = reinterpret_cast<void*>(&mock_mod_clear_ref);
    g_base_mod_vtbl[kModVfnReserve]   = reinterpret_cast<void*>(&mock_mod_reserve);

    g_pooled_mod_vtbl[kModVfnIsEmpty] = reinterpret_cast<void*>(&mock_mod_is_empty);
    g_pooled_mod_vtbl[kModVfnRelease] = reinterpret_cast<void*>(&mock_mod_pooled_release);
    g_pooled_mod_vtbl[kModVfnClear]   = reinterpret_cast<void*>(&mock_mod_clear_ref);
    g_pooled_mod_vtbl[kModVfnReserve] = reinterpret_cast<void*>(&mock_mod_reserve);
}

// ============================================================================
// Suite 1: Exhaustive 4x2 Unrolled ARM NEON Single-ID Search (Lengths 0..131)
// ============================================================================

bool test_neon_single_id_exhaustive() {
    alignas(64) int32_t storage[160];
    for (int32_t align_off = 0; align_off < 4; ++align_off) {
        int32_t* buf = storage + align_off;
        for (int32_t len = 0; len <= 131; ++len) {
            for (int32_t i = 0; i < len; ++i) {
                buf[i] = 1000 + i * 7;
            }
            // Guard sentinels just before and after [0..len)
            if (align_off > 0) {
                buf[-1] = 777777;
            }
            buf[len]     = 777777;
            buf[len + 1] = 777777;

            // 1. Miss must return -1 and never read out-of-bounds sentinels
            TEST_ASSERT(neon_find_id_4x2(buf, len, 777777) == -1, "neon_find_id_4x2 sentinel overrun");
            TEST_ASSERT(neon_find_id_4x2(buf, len, -999999) == -1, "neon_find_id_4x2 negative miss");

            // 2. Hit at every index [0 .. len-1]
            for (int32_t pos = 0; pos < len; ++pos) {
                const int32_t got = neon_find_id_4x2(buf, len, 1000 + pos * 7);
                TEST_ASSERT(got == pos, "neon_find_id_4x2 exact index mismatch");
            }

            // 3. Duplicate IDs must return earliest index
            if (len >= 2) {
                const int32_t p1 = len / 3;
                const int32_t p2 = (len * 2) / 3;
                if (p1 < p2) {
                    const int32_t saved = buf[p2];
                    buf[p2] = buf[p1];
                    TEST_ASSERT(neon_find_id_4x2(buf, len, buf[p1]) == p1,
                                "neon_find_id_4x2 duplicate earliest-lane tie-break");
                    buf[p2] = saved;
                }
            }
        }
    }
    return true;
}

// ============================================================================
// Suite 2: Exhaustive Single-Pass Dual-ID 4x2 ARM NEON Search (Lengths 0..131)
// ============================================================================

bool test_neon_dual_id_exhaustive() {
    alignas(64) int32_t storage[160];
    for (int32_t align_off = 0; align_off < 4; ++align_off) {
        int32_t* buf = storage + align_off;
        for (int32_t len = 0; len <= 131; ++len) {
            for (int32_t i = 0; i < len; ++i) {
                buf[i] = 2000 + i * 3;
            }
            buf[len] = 888888;

            int32_t ia = -9, ib = -9;
            // Both miss
            neon_find_dual_id_4x2(buf, len, 888888, 999999, &ia, &ib);
            TEST_ASSERT(ia == -1 && ib == -1, "dual miss failed");

            // Sweep representative pairs across all 8-wide chunks + 4-wide + scalar tails
            for (int32_t pa = 0; pa < len; pa += (len > 36 ? 3 : 1)) {
                const int32_t id_a = 2000 + pa * 3;
                // Only A hits
                neon_find_dual_id_4x2(buf, len, id_a, 999999, &ia, &ib);
                TEST_ASSERT(ia == pa && ib == -1, "dual A-only failed");
                // Only B hits
                neon_find_dual_id_4x2(buf, len, 999999, id_a, &ia, &ib);
                TEST_ASSERT(ia == -1 && ib == pa, "dual B-only failed");
                // Same ID (id_a == id_b)
                neon_find_dual_id_4x2(buf, len, id_a, id_a, &ia, &ib);
                TEST_ASSERT(ia == pa && ib == pa, "dual id_a==id_b failed");

                for (int32_t pb = 0; pb < len; pb += (len > 36 ? 5 : 1)) {
                    const int32_t id_b = 2000 + pb * 3;
                    neon_find_dual_id_4x2(buf, len, id_a, id_b, &ia, &ib);
                    TEST_ASSERT(ia == pa && ib == pb, "dual (pa, pb) mismatch");
                }
            }

            // Duplicate latching within the same 8-wide NEON iteration
            if (len >= 8) {
                const int32_t s3 = buf[3], s6 = buf[6], s7 = buf[7];
                buf[3] = 55555;
                buf[6] = 55555;
                buf[7] = 66666;
                neon_find_dual_id_4x2(buf, len, 55555, 66666, &ia, &ib);
                TEST_ASSERT(ia == 3 && ib == 7, "dual intra-chunk duplicate earliest index failed");
                buf[3] = s3;
                buf[6] = s6;
                buf[7] = s7;
            }
        }
    }
    return true;
}

// ============================================================================
// Suite 3: ShipModDualLookup & ModifierValueLookup Fuzzing + Robin-Hood + 0x20 Clamp
// ============================================================================

struct MockShipSize {
    uint8_t raw[0xA00];
    std::vector<uint8_t> buckets;

    void init_robin_hood(uint32_t pow2_cap, const std::vector<std::pair<int32_t, int32_t>>& pairs) {
        std::memset(raw, 0, sizeof(raw));
        const uint32_t mask = pow2_cap - 1u;
        const uint32_t max_possible_psl = 32u;
        buckets.assign(static_cast<size_t>(pow2_cap + max_possible_psl + 4u) * kShipMultBucketStride, 0u);

        uint8_t max_psl_seen = 0u;
        for (const auto& kv : pairs) {
            int32_t  key = kv.first;
            int32_t  val = kv.second;
            uint32_t idx = fnv1a_u32_le(static_cast<uint32_t>(key)) & mask;
            uint8_t  psl = 1u;
            for (;;) {
                uint8_t* b = buckets.data() + static_cast<size_t>(idx) * kShipMultBucketStride;
                if (b[0] == 0u) {
                    b[0] = psl;
                    *reinterpret_cast<int32_t*>(b + 4u) = key;
                    *reinterpret_cast<int32_t*>(b + 8u) = val;
                    if (psl > max_psl_seen) max_psl_seen = psl;
                    break;
                }
                if (b[0] < psl) {
                    std::swap(psl, b[0]);
                    std::swap(key, *reinterpret_cast<int32_t*>(b + 4u));
                    std::swap(val, *reinterpret_cast<int32_t*>(b + 8u));
                    if (psl > max_psl_seen) max_psl_seen = psl;
                }
                ++psl;
                ++idx;
            }
        }

        *reinterpret_cast<uint8_t**>(raw + kShipMultBucketsOff) = buckets.data();
        *reinterpret_cast<uint32_t*>(raw + kShipMultMaskOff)    = mask;
        raw[kShipMultMaxPslOff]                                 = max_psl_seen;
    }
};

bool test_ship_dual_lookup_and_single_lookup_fuzz() {
    init_mock_vtables();
    Rng64 rng(0xC0FFEE123456789ULL);

    for (int32_t id = 0; id < kNumMockDefs; ++id) {
        const uint32_t clamp_bit = ((rng.next() & 3ULL) == 0ULL) ? kModDefClamp0To1Flag : 0u;
        set_mock_def(id, 0xFFFFFFFFu, clamp_bit);
    }
    // Explicitly test default mult ID 0x25F with and without clamping across trials
    set_mock_def(kShipDefaultMultModId, 0xFFFFFFFFu, kModDefClamp0To1Flag);

    MacPopmodHermeticConfig cfg{};
    cfg.mod_defs_base          = g_mock_defs;
    cfg.mod_node_mgr           = g_mock_mgr;
    cfg.empty_ref_string       = &g_empty_refstr;
    cfg.fn_base_is_empty       = reinterpret_cast<void*>(&mock_mod_is_empty);
    cfg.fn_noop_release        = reinterpret_cast<void*>(&mock_mod_noop_release);
    cfg.fn_pooled_release      = reinterpret_cast<void*>(&mock_mod_pooled_release);
    cfg.orig_ship_dual_lookup  = &ref_ship_dual_lookup;
    cfg.orig_mod_value_lookup  = &ref_mod_value_lookup;
    cfg.orig_add_entry_unscaled = &ref_add_entry_unscaled;
    cfg.orig_add_entry_scaled  = &ref_add_entry_scaled;
    cfg.orig_copy_scaled       = &ref_copy_scaled;
    cfg.orig_mod_clear         = &mock_mod_clear_ref;
    cfg.enable_verify          = true; // Exercise live MTS_POPMOD_VERIFY=1 shadow check!
    TEST_ASSERT(init_hermetic_test_mode(cfg), "init_hermetic_test_mode failed");

    // Build a dense Robin-Hood table with deliberate multi-step probe chains
    MockShipSize ship;
    std::vector<std::pair<int32_t, int32_t>> mappings;
    for (int32_t k = 1; k <= 44; ++k) {
        // Include self-mult (id == mult_id) at k == 17!
        const int32_t mult_id = (k == 17) ? 17 : (500 + k);
        mappings.push_back({k, mult_id});
    }
    ship.init_robin_hood(64u, mappings);

    // Also explicitly test the `cur == end_ptr` sentinel branch (`mask + max_psl + 1` -> 0x25F)
    {
        MockShipSize sentinel_ship;
        sentinel_ship.init_robin_hood(8u, {});
        const uint32_t mask = 7u;
        sentinel_ship.raw[kShipMultMaxPslOff] = 2u; // end_idx = 7 + 2 + 1 = 10
        // Pick a key whose (fnv1a & 7) == 7, then place chain at 7,8,9,10 with key at 10!
        int32_t target_k = 1;
        while ((fnv1a_u32_le(static_cast<uint32_t>(target_k)) & mask) != 7u) {
            ++target_k;
        }
        for (uint32_t slot = 7u; slot <= 10u; ++slot) {
            uint8_t* b = sentinel_ship.buckets.data() + slot * kShipMultBucketStride;
            b[0] = static_cast<uint8_t>(slot - 7u + 1u); // PSL 1, 2, 3, 4
            *reinterpret_cast<int32_t*>(b + 4u) = (slot == 10u) ? target_k : -999;
            *reinterpret_cast<int32_t*>(b + 8u) = 321; // must be ignored because slot 10 == end_idx!
        }
        TEST_ASSERT(ship_lookup_mult_mod_id(&sentinel_ship, target_k) == kShipDefaultMultModId,
                    "Robin-Hood end_ptr sentinel must fall back to 0x25F");
    }

    // Fuzz every length 0..129 + 10,000 lookup queries
    MockArm64Modifier mod;
    init_mock_mod(&mod, false);
    std::vector<int32_t>       ids_vec(140);
    std::vector<MockModEntry16> vals_vec(140);
    mod.ids_data()  = ids_vec.data();
    mod.ids_cap()   = 140;
    mod.vals_data() = vals_vec.data();
    mod.vals_cap()  = 140;

    for (int32_t len = 0; len <= 129; ++len) {
        // Flip 0x25F clamp bit every odd length
        set_mock_def(kShipDefaultMultModId, 0xFFFFFFFFu, (len & 1) ? kModDefClamp0To1Flag : 0u);

        // Generate unique random modifier IDs with negative, [0..100000], and >100000 values
        for (int32_t i = 0; i < len; ++i) {
            int32_t cand = 0;
            bool dup = false;
            if (i == len / 2) {
                cand = kShipDefaultMultModId;
            } else {
                do {
                    dup = false;
                    cand = rng.range_i32(1, 700);
                    if (cand == kShipDefaultMultModId) {
                        dup = true;
                        continue;
                    }
                    for (int32_t j = 0; j < i; ++j) {
                        if (ids_vec[j] == cand) {
                            dup = true;
                            break;
                        }
                    }
                } while (dup);
            }
            ids_vec[i] = cand;

            int64_t v = 0;
            switch (rng.next() & 3ULL) {
                case 0: v = -static_cast<int64_t>(rng.next() % 500000ULL) - 1LL; break;
                case 1: v = static_cast<int64_t>(rng.next() % 100001ULL); break;
                case 2: v = 100001LL + static_cast<int64_t>(rng.next() % 900000ULL); break;
                default: v = (rng.next() & 1ULL) ? 0LL : 100000LL; break;
            }
            vals_vec[i] = {v, cand, 0u};
        }
        mod.ids_size()  = len;
        mod.vals_size() = len;

        for (int trial = 0; trial < 80; ++trial) {
            const int32_t qid = (trial < 48) ? (trial + 1) : rng.range_i32(0, 750);
            const int64_t got_dual = detour_ship_mod_dual_lookup(&ship, &mod, qid);
            const int64_t exp_dual = ref_ship_dual_lookup(&ship, &mod, qid);
            TEST_ASSERT(got_dual == exp_dual, "ShipModDualLookup fuzz mismatch");

            const int64_t got_single = detour_mod_value_lookup(&mod, qid);
            const int64_t exp_single = ref_mod_value_lookup(&mod, qid);
            TEST_ASSERT(got_single == exp_single, "ModifierValueLookup fuzz mismatch");
        }
    }

    const MacPopmodStatsSnapshot st = get_stats_snapshot();
    TEST_ASSERT(st.dual_lookup_calls == 130u * 80u, "dual_lookup_calls count mismatch");
    TEST_ASSERT(st.single_lookup_calls == 130u * 80u, "single_lookup_calls count mismatch");
    TEST_ASSERT(st.verify_checks == 2u * 130u * 80u, "verify_checks count mismatch");
    TEST_ASSERT(st.verify_mismatches == 0u, "MTS_POPMOD_VERIFY reported non-zero lookup mismatches");

    mod.ids_data()  = nullptr;
    mod.vals_data() = nullptr;
    shutdown_hermetic_test_mode();
    return true;
}

// ============================================================================
// Suite 4: CFixedPoint, AddEntry*, CopyScaled NEON 64B, Clear & Leaf Skips
// ============================================================================

int64_t ref_arm64_cfixed_mul(int64_t a, int64_t b) {
    if (a >= -3037000499LL && a <= 3037000499LL && b >= -3037000499LL && b <= 3037000499LL) {
        return (a * b) / 100000LL;
    }
    const int64_t hi = (b > a) ? b : a;
    const int64_t lo = (a < b) ? a : b;
    const int64_t q  = hi / 100000LL;
    const int64_t r  = hi - q * 100000LL;
    const int64_t rl = static_cast<int64_t>(static_cast<uint64_t>(r) * static_cast<uint64_t>(lo));
    return static_cast<int64_t>(static_cast<uint64_t>(q) * static_cast<uint64_t>(lo) +
                                static_cast<uint64_t>(rl / 100000LL));
}

std::atomic<uint32_t> g_ensure_updated_count{0u};
std::atomic<uint32_t> g_mark_dirty_count{0u};
std::atomic<uint32_t> g_last_dirty_mask{0u};
std::atomic<uint32_t> g_reg_link_count{0u};

void mock_ensure_updated(void*) { g_ensure_updated_count.fetch_add(1u, std::memory_order_relaxed); }
void mock_mark_dirty(void*, uint32_t mask) {
    g_mark_dirty_count.fetch_add(1u, std::memory_order_relaxed);
    g_last_dirty_mask.store(mask, std::memory_order_relaxed);
}
void mock_reg_child_link(void*, void*) { g_reg_link_count.fetch_add(1u, std::memory_order_relaxed); }

bool test_cmodifier_and_node_neon_kernels() {
    init_mock_vtables();

    // 1. Exhaustive boundary test of cfixed_mul_100000 (including large-operand overflow avoidance)
    const int64_t vals[] = {
        0LL, 1LL, -1LL, 33333LL, -33333LL, 99999LL, -99999LL, 100000LL, -100000LL,
        150000LL, -250000LL, 3037000499LL, -3037000499LL, 3037000500LL, -3037000500LL,
        4000000050LL, -4000000050LL, 900000000000LL, -900000000000LL
    };
    for (int64_t a : vals) {
        for (int64_t b : vals) {
            TEST_ASSERT(cfixed_mul_100000(a, b) == ref_arm64_cfixed_mul(a, b),
                        "cfixed_mul_100000 boundary parity failed");
        }
    }

    for (int32_t id = 0; id < kNumMockDefs; ++id) {
        const uint32_t cat = (1u << (static_cast<uint32_t>(id) & 7u));
        set_mock_def(id, cat, 0u);
    }
    std::memset(g_mock_mgr, 0, sizeof(g_mock_mgr));
    g_mock_mgr[kModMgrTrackDirtyOff] = 1u;

    MacPopmodHermeticConfig cfg{};
    cfg.mod_defs_base           = g_mock_defs;
    cfg.mod_node_mgr            = g_mock_mgr;
    cfg.empty_ref_string        = &g_empty_refstr;
    cfg.fn_base_is_empty        = reinterpret_cast<void*>(&mock_mod_is_empty);
    cfg.fn_noop_release         = reinterpret_cast<void*>(&mock_mod_noop_release);
    cfg.fn_pooled_release       = reinterpret_cast<void*>(&mock_mod_pooled_release);
    cfg.fn_ensure_updated       = &mock_ensure_updated;
    cfg.fn_mark_dirty           = &mock_mark_dirty;
    cfg.fn_register_child_link  = &mock_reg_child_link;
    cfg.orig_add_entry_unscaled = &ref_add_entry_unscaled;
    cfg.orig_add_entry_scaled   = &ref_add_entry_scaled;
    cfg.orig_add_modifier       = &ref_add_modifier;
    cfg.orig_copy_scaled        = &ref_copy_scaled;
    cfg.orig_mod_clear          = &mock_mod_clear_ref;
    cfg.enable_verify           = true;
    TEST_ASSERT(init_hermetic_test_mode(cfg), "init_hermetic_test_mode failed");

    // 2. AddEntryUnscaled & AddEntryScaled across SBO -> heap growth -> NEON hits (len up to 73)
    MockArm64Modifier fast_m, ref_m;
    init_mock_mod(&fast_m, false);
    init_mock_mod(&ref_m, false);
    fast_m.cat_mask() = 0xDFu; // exclude bit 5 (id % 8 == 5)
    ref_m.cat_mask()  = 0xDFu;

    Rng64 rng(0xBEEFCAFE42ULL);
    for (int step = 0; step < 300; ++step) {
        const int32_t id = rng.range_i32(1, 73);
        const int64_t v  = static_cast<int64_t>(rng.range_i32(-250000, 250000));
        const MockModEntry16 e{v, id, 0u};
        if (step & 1) {
            const int64_t sc = static_cast<int64_t>(rng.range_i32(-50000, 200000));
            detour_add_entry_scaled(&fast_m, &e, sc);
            ref_add_entry_scaled(&ref_m, &e, sc);
        } else {
            detour_add_entry_unscaled(&fast_m, &e);
            ref_add_entry_unscaled(&ref_m, &e);
        }
    }
    TEST_ASSERT(fast_m.ids_size() == ref_m.ids_size() && fast_m.vals_size() == ref_m.vals_size(),
                "AddEntry size parity failed");
    for (int32_t i = 0; i < fast_m.vals_size(); ++i) {
        TEST_ASSERT(fast_m.ids_data()[i] == ref_m.ids_data()[i], "AddEntry id order mismatch");
        TEST_ASSERT(fast_m.vals_data()[i].id == ref_m.vals_data()[i].id &&
                    fast_m.vals_data()[i].val == ref_m.vals_data()[i].val,
                    "AddEntry val parity mismatch");
    }

    // 3. CopyScaled 64B NEON bulk de-interleave + filtered/scaled paths across lengths 0..67
    MockRefString custom_name{g_refstr_vtbl, {1}, "PlanetMod"};
    for (int32_t len = 0; len <= 67; ++len) {
        MockArm64Modifier src, dst_fast, dst_ref;
        init_mock_mod(&src, false);
        init_mock_mod(&dst_fast, false);
        init_mock_mod(&dst_ref, false);
        mock_mod_reserve(&src, len > 0 ? len : 4, 0);
        src.name_ptr() = mock_refstr_addref(&custom_name);
        for (int32_t k = 0; k < len; ++k) {
            src.ids_data()[k]  = k + 1;
            src.vals_data()[k] = {static_cast<int64_t>(k * 12345 - 50000), k + 1, static_cast<uint32_t>(0xA500 + k)};
        }
        src.ids_size()  = len;
        src.vals_size() = len;

        // 3a. Unscaled unfiltered (triggers 64B NEON vuzp2q_s64 + vuzp1q_s32 bulk path!)
        detour_copy_scaled(&dst_fast, &src, kFixedScale, 0xFFFFFFFFu, 0u);
        ref_copy_scaled(&dst_ref, &src, kFixedScale, 0xFFFFFFFFu, 0u);
        TEST_ASSERT(dst_fast.ids_size() == len && dst_ref.ids_size() == len, "CopyScaled bulk size");
        for (int32_t k = 0; k < len; ++k) {
            TEST_ASSERT(dst_fast.ids_data()[k] == dst_ref.ids_data()[k], "CopyScaled NEON deinterleaved id");
            TEST_ASSERT(dst_fast.vals_data()[k].val == dst_ref.vals_data()[k].val &&
                        dst_fast.vals_data()[k].id  == dst_ref.vals_data()[k].id &&
                        dst_fast.vals_data()[k].pad == dst_ref.vals_data()[k].pad,
                        "CopyScaled NEON bulk val/pad");
        }

        // 3b. Scaled & category-filtered
        detour_copy_scaled(&dst_fast, &src, 75000LL, 0x3Fu, 0x04u);
        ref_copy_scaled(&dst_ref, &src, 75000LL, 0x3Fu, 0x04u);
        TEST_ASSERT(dst_fast.ids_size() == dst_ref.ids_size(), "CopyScaled filtered size");
        for (int32_t k = 0; k < dst_fast.vals_size(); ++k) {
            TEST_ASSERT(dst_fast.ids_data()[k] == dst_ref.ids_data()[k] &&
                        dst_fast.vals_data()[k].val == dst_ref.vals_data()[k].val,
                        "CopyScaled filtered val");
        }

        mock_refstr_release(src.name_ptr());
        mock_refstr_release(dst_fast.name_ptr());
        mock_refstr_release(dst_ref.name_ptr());
        destroy_mock_mod(&src);
        destroy_mock_mod(&dst_fast);
        destroy_mock_mod(&dst_ref);
    }
    TEST_ASSERT(custom_name.refcount.load() == 1, "CopyScaled CRefString refcount leak");

    // 4. Fused CModifier::Clear: devirtualized no-op + LSE pooled FIFO freelist + label release
    {
        MockArm64Modifier parent, static_child, pooled1, pooled2;
        init_mock_mod(&parent, false);
        init_mock_mod(&static_child, false); // vfn[12] == mock_mod_noop_release
        init_mock_mod(&pooled1, true);       // vfn[12] == mock_mod_pooled_release, rc = 1
        init_mock_mod(&pooled2, true);       // vfn[12] == mock_mod_pooled_release, rc = 2 (survives!)
        pooled2.refcount() = 2;

        MockRefString child_lbl{g_refstr_vtbl, {2}, "TraitLabel"};
        mock_mod_reserve(&parent, 4, 4);
        parent.children_data()[0] = {&static_child, kFixedScale, &g_empty_refstr, 0xFFFFFFFFu, 0u, {0, 0, 0}};
        parent.children_data()[1] = {&pooled1,      kFixedScale, &child_lbl,      0xFFFFFFFFu, 1u, {0, 0, 0}};
        parent.children_data()[2] = {&pooled2,      kFixedScale, &g_empty_refstr, 0xFFFFFFFFu, 0u, {0, 0, 0}};
        parent.children_size() = 3;
        parent.ids_size()      = 2;
        parent.vals_size()     = 2;

        uint8_t freelist[24] = {};
        detour_mod_clear(&parent, freelist);

        TEST_ASSERT(parent.children_size() == 0 && parent.ids_size() == 0 && parent.vals_size() == 0,
                    "Clear did not zero sizes");
        TEST_ASSERT(pooled1.refcount() == 0, "pooled1 refcount should drop to 0");
        TEST_ASSERT(pooled2.refcount() == 1, "pooled2 refcount should drop from 2 to 1");
        TEST_ASSERT(*reinterpret_cast<void**>(freelist + 0) == &pooled1 &&
                    *reinterpret_cast<void**>(freelist + 8) == &pooled1,
                    "pooled1 was not linked into freelist head/tail");
        TEST_ASSERT(child_lbl.refcount.load() == 1, "non-empty CRefString label was not released");
        destroy_mock_mod(&parent);
        destroy_mock_mod(&static_child);
        destroy_mock_mod(&pooled1);
        destroy_mock_mod(&pooled2);
    }

    // 5. CModifierNode::AddChildNode & AddScaledChildEntry leaf dirty-scan skip vs non-leaf MarkDirty
    {
        alignas(64) uint8_t dst_node[0x180] = {};
        alignas(64) uint8_t src_node[0x180] = {};
        init_mock_mod(reinterpret_cast<MockArm64Modifier*>(dst_node + kModNodeModOff), false);
        init_mock_mod(reinterpret_cast<MockArm64Modifier*>(src_node + kModNodeModOff), false);
        auto* dst_em = reinterpret_cast<MockArm64Modifier*>(dst_node + kModNodeModOff);
        auto* src_em = reinterpret_cast<MockArm64Modifier*>(src_node + kModNodeModOff);
        dst_em->track_depth() = 0; // leaf popmod mode
        MockModEntry16 e1{50000LL, 3, 0u}; // cat = 1 << 3 = 0x08
        detour_add_entry_unscaled(src_em, &e1);

        // 5a. Leaf node (m_ChildCount == 0 at +0x150): must skip MarkDirty!
        g_mark_dirty_count.store(0u);
        g_ensure_updated_count.store(0u);
        g_reg_link_count.store(0u);
        detour_add_child_node(dst_node, src_node, kFixedScale, 0xFFFFFFFFu);
        TEST_ASSERT(g_ensure_updated_count.load() == 1u && g_reg_link_count.load() == 1u,
                    "AddChildNode must call EnsureUpdated + RegisterChildLink");
        TEST_ASSERT(g_mark_dirty_count.load() == 0u, "Leaf AddChildNode must skip MarkDirty");
        TEST_ASSERT(dst_em->vals_size() == 1 && dst_em->vals_data()[0].val == 50000LL,
                    "Leaf AddChildNode did not merge entry");

        // 5b. Non-leaf node (m_ChildCount == 2 at +0x150): must call MarkDirty with exact category mask 0x08!
        *reinterpret_cast<uint32_t*>(dst_node + kModNodeChildCountOff) = 2u;
        detour_add_child_node(dst_node, src_node, kFixedScale, 0xFFFFFFFFu);
        TEST_ASSERT(g_mark_dirty_count.load() == 1u && g_last_dirty_mask.load() == 0x08u,
                    "Non-leaf AddChildNode MarkDirty mask mismatch");

        // 5c. AddScaledChildEntry leaf vs non-leaf
        MockModChild32 centry{src_em, 50000LL, &g_empty_refstr, 0xFFFFFFFFu, 0u, {0, 0, 0}};
        *reinterpret_cast<uint32_t*>(dst_node + kModNodeChildCountOff) = 0u;
        g_mark_dirty_count.store(0u);
        detour_add_scaled_child_entry(dst_node, &centry, 200000LL, 0xFFFFFFFFu); // 0.5 * 2.0 = 1.0 -> +50000
        TEST_ASSERT(g_mark_dirty_count.load() == 0u, "Leaf AddScaledChildEntry must skip MarkDirty");
        TEST_ASSERT(dst_em->vals_data()[0].val == 150000LL, "AddScaledChildEntry combined scale mismatch");

        destroy_mock_mod(dst_em);
        destroy_mock_mod(src_em);
    }

    const MacPopmodStatsSnapshot st = get_stats_snapshot();
    TEST_ASSERT(st.verify_mismatches == 0u, "Suite 4 verify_mismatches != 0");
    TEST_ASSERT(st.copy_scaled_neon_bulk >= 60u, "Expected 64B NEON bulk CopyScaled executions");
    TEST_ASSERT(st.add_child_leaf_skips >= 1u && st.add_scaled_leaf_skips >= 1u, "Expected leaf skips");

    destroy_mock_mod(&fast_m);
    destroy_mock_mod(&ref_m);
    shutdown_hermetic_test_mode();
    return true;
}

// ============================================================================
// Suite 5: Stage 8A Lazy Pop-Modifier Tree, All-12 AAPCS64 X8 Naked Thunks,
//          All-or-Nothing Gate, Mid-Tick Drift Restore & 8-Thread M1 Pro Stress
// ============================================================================

struct alignas(64) MockPopGroup {
    uint8_t raw[0x1C0];

    uint32_t&          handle() noexcept    { return *reinterpret_cast<uint32_t*>(raw + kPopGroupHandleOff); }
    uint8_t*           node() noexcept      { return raw + kPopGroupModNodeOff; }
    MockArm64Modifier* mod() noexcept       { return reinterpret_cast<MockArm64Modifier*>(raw + kPopGroupModOff); }
    pthread_mutex_t*   mutex() noexcept     { return reinterpret_cast<pthread_mutex_t*>(raw + kPopGroupModNodeOff + kModNodeMutexOff); }
    uint8_t*           freelist() noexcept  { return raw + kPopGroupModNodeOff + kModNodeFreelistOff; }
    uint16_t&          flags() noexcept     { return *reinterpret_cast<uint16_t*>(raw + kPopGroupFlagsOff); }

    // Test upstream source modifiers attached to this pop group
    MockArm64Modifier* src_planet  = nullptr;
    MockArm64Modifier* src_species = nullptr;
};

struct MockEntityPoolSlot {
    uint64_t      meta;
    MockPopGroup* ptr;
};

struct MockPopGroupPool {
    uint8_t                         raw[0x40];
    std::vector<MockEntityPoolSlot> slots;

    void init(uint32_t cap) {
        std::memset(raw, 0, sizeof(raw));
        slots.assign(cap, {0ULL, nullptr});
        *reinterpret_cast<MockEntityPoolSlot**>(raw + kEntityPoolSlotsOff) = slots.data();
        *reinterpret_cast<uint32_t*>(raw + kEntityPoolCapOff)              = cap;
        *reinterpret_cast<int32_t*>(raw + kEntityPoolMaxIdOff)             = -1;
    }

    void bind(uint32_t idx, uint32_t gen, MockPopGroup* pg) {
        slots[idx] = {static_cast<uint64_t>(gen), pg};
        pg->handle() = (gen << 24) | (idx & 0x00FFFFFFu);
        int32_t& max_id = *reinterpret_cast<int32_t*>(raw + kEntityPoolMaxIdOff);
        if (static_cast<int32_t>(idx) > max_id) {
            max_id = static_cast<int32_t>(idx);
        }
    }
};

void mock_pthread_lock(void* mtx)   { pthread_mutex_lock(static_cast<pthread_mutex_t*>(mtx)); }
void mock_pthread_unlock(void* mtx) { pthread_mutex_unlock(static_cast<pthread_mutex_t*>(mtx)); }

void mock_rebuild_popgroup_mod(void* pg_ptr, void* node_ptr) {
    auto* pg = reinterpret_cast<MockPopGroup*>(pg_ptr);
    if ((pg->flags() & 1u) != 0u || node_ptr != pg->node()) {
        return;
    }
    detour_mod_clear(pg->mod(), pg->freelist());
    static MockRefString planet_lbl{g_refstr_vtbl, {1000000}, "Planet"};
    static MockRefString species_lbl{g_refstr_vtbl, {1000000}, "Species"};
    void* pl_ptr = &planet_lbl;
    void* sp_ptr = &species_lbl;
    if (pg->src_planet) {
        detour_add_modifier(pg->mod(), pg->src_planet, pg->freelist(), kFixedScale, 0xFFFFFFFFu, 0u, &pl_ptr);
    }
    if (pg->src_species) {
        detour_add_modifier(pg->mod(), pg->src_species, pg->freelist(), kFixedScale, 0xFFFFFFFFu, 0u, &sp_ptr);
    }
}

// Non-trivial 24-byte C++ return struct: under Itanium C++ ABI / AAPCS64, a class
// with a non-trivial destructor MUST be returned via indirect result register X8!
struct Arm64SretString24 {
    uint64_t magic;
    int32_t  seen_children;
    int32_t  seen_arg1;
    uint64_t checksum;

    Arm64SretString24() : magic(0), seen_children(-1), seen_arg1(0), checksum(0) {}
    ~Arm64SretString24() {
        // Non-trivial dtor forces AAPCS64 X8 sret indirect result passing
        asm volatile("" ::: "memory");
    }
};

// Target callee for slots 0..7 (CModifier* in X0, sret in X8, plus X1..X7, D0..D7, and 2 stack args!)
Arm64SretString24 mock_orig_tooltip_mod_in_x0(
    const void* mod,
    int32_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7,
    uint64_t stack_arg0, uint64_t stack_arg1)
{
    Arm64SretString24 out;
    const auto* m = reinterpret_cast<const MockArm64Modifier*>(mod);
    out.magic         = 0xA8524554BEEF0000ULL;
    out.seen_children = m->children_size();
    out.seen_arg1     = a1;
    const uint64_t fp_sum = static_cast<uint64_t>(d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7);
    out.checksum      = a2 ^ a3 ^ a4 ^ a5 ^ a6 ^ a7 ^ fp_sum ^ stack_arg0 ^ (stack_arg1 << 1);
    return out;
}

// Target callee for slots 8..9 (CModifier* in X2, sret in X8, plus X0..X7, D0..D7, stack args)
Arm64SretString24 mock_orig_tooltip_mod_in_x2(
    uint64_t a0, int32_t a1, const void* mod, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7,
    uint64_t stack_arg0, uint64_t stack_arg1)
{
    Arm64SretString24 out;
    const auto* m = reinterpret_cast<const MockArm64Modifier*>(mod);
    out.magic         = 0xA8524554BEEF0002ULL;
    out.seen_children = m->children_size();
    out.seen_arg1     = a1;
    const uint64_t fp_sum = static_cast<uint64_t>(d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7);
    out.checksum      = a0 ^ a3 ^ a4 ^ a5 ^ a6 ^ a7 ^ fp_sum ^ stack_arg0 ^ (stack_arg1 << 1);
    return out;
}

// Target callee for slots 10..11 (CModifier* in X3, sret in X8, plus X0..X7, D0..D7, stack args)
Arm64SretString24 mock_orig_tooltip_mod_in_x3(
    uint64_t a0, int32_t a1, uint64_t a2, const void* mod, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    double d0, double d1, double d2, double d3, double d4, double d5, double d6, double d7,
    uint64_t stack_arg0, uint64_t stack_arg1)
{
    Arm64SretString24 out;
    const auto* m = reinterpret_cast<const MockArm64Modifier*>(mod);
    out.magic         = 0xA8524554BEEF0003ULL;
    out.seen_children = m->children_size();
    out.seen_arg1     = a1;
    const uint64_t fp_sum = static_cast<uint64_t>(d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7);
    out.checksum      = a0 ^ a2 ^ a4 ^ a5 ^ a6 ^ a7 ^ fp_sum ^ stack_arg0 ^ (stack_arg1 << 1);
    return out;
}

void cleanup_allocated_pooled_mods() {
    pthread_mutex_lock(&g_pool_alloc_mtx);
    for (MockArm64Modifier* m : g_allocated_pooled_mods) {
        destroy_mock_mod(m);
        delete m;
    }
    g_allocated_pooled_mods.clear();
    pthread_mutex_unlock(&g_pool_alloc_mtx);
}

bool test_stage8a_lazy_tree_and_aapcs64_x8_thunks() {
    init_mock_vtables();
    for (int32_t id = 0; id < kNumMockDefs; ++id) {
        set_mock_def(id, 0xFFFFFFFFu, 0u);
    }

    MockArm64Modifier planet_mod, species_mod;
    init_mock_mod(&planet_mod, false);
    init_mock_mod(&species_mod, false);
    MockModEntry16 pe1{20000LL, 10, 0u}, pe2{35000LL, 20, 0u};
    MockModEntry16 se1{15000LL, 10, 0u}, se2{-5000LL, 30, 0u};
    ref_add_entry_unscaled(&planet_mod, &pe1);
    ref_add_entry_unscaled(&planet_mod, &pe2);
    ref_add_entry_unscaled(&species_mod, &se1);
    ref_add_entry_unscaled(&species_mod, &se2);

    constexpr uint32_t kNumPops = 24u;
    MockPopGroupPool pool;
    pool.init(64u);
    MockPopGroup null_sentinel{};
    std::vector<MockPopGroup> pops(kNumPops);
    for (uint32_t i = 0; i < kNumPops; ++i) {
        std::memset(pops[i].raw, 0, sizeof(pops[i].raw));
        pthread_mutex_init(pops[i].mutex(), nullptr);
        init_mock_mod(pops[i].mod(), false);
        pops[i].src_planet  = &planet_mod;
        pops[i].src_species = &species_mod;
        pool.bind(i, 1u, &pops[i]);
    }

    MacPopmodHermeticConfig cfg{};
    cfg.mod_defs_base           = g_mock_defs;
    cfg.mod_node_mgr            = g_mock_mgr;
    cfg.popgroup_pool           = pool.raw;
    cfg.popgroup_null_sentinel  = &null_sentinel;
    cfg.empty_ref_string        = &g_empty_refstr;
    cfg.fn_base_is_empty        = reinterpret_cast<void*>(&mock_mod_is_empty);
    cfg.fn_noop_release         = reinterpret_cast<void*>(&mock_mod_noop_release);
    cfg.fn_pooled_release       = reinterpret_cast<void*>(&mock_mod_pooled_release);
    cfg.fn_mutex_lock           = &mock_pthread_lock;
    cfg.fn_mutex_unlock         = &mock_pthread_unlock;
    cfg.orig_rebuild_popgroup   = &mock_rebuild_popgroup_mod;
    cfg.orig_add_entry_unscaled = &ref_add_entry_unscaled;
    cfg.orig_add_entry_scaled   = &ref_add_entry_scaled;
    cfg.orig_add_modifier       = &ref_add_modifier;
    cfg.orig_copy_scaled        = &ref_copy_scaled;
    cfg.orig_mod_clear          = &mock_mod_clear_ref;
    for (size_t s = 0; s < 8u; ++s) {
        cfg.orig_tooltip_readers[s] = reinterpret_cast<void*>(&mock_orig_tooltip_mod_in_x0);
    }
    cfg.orig_tooltip_readers[8]  = reinterpret_cast<void*>(&mock_orig_tooltip_mod_in_x2);
    cfg.orig_tooltip_readers[9]  = reinterpret_cast<void*>(&mock_orig_tooltip_mod_in_x2);
    cfg.orig_tooltip_readers[10] = reinterpret_cast<void*>(&mock_orig_tooltip_mod_in_x3);
    cfg.orig_tooltip_readers[11] = reinterpret_cast<void*>(&mock_orig_tooltip_mod_in_x3);
    cfg.enable_verify = true;

    TEST_ASSERT(init_hermetic_test_mode(cfg), "init_hermetic_test_mode lazy failed");

    // 1. Rebuild all 12 pop groups lazily (under MTS_POPMOD_VERIFY=1!) -> m_Children elided, m_Vals exact!
    for (uint32_t i = 0; i < 12u; ++i) {
        detour_rebuild_popgroup_mod(&pops[i], pops[i].node());
        TEST_ASSERT(is_slot_currently_elided(i), "PopGroup slot should be elided after rebuild");
        TEST_ASSERT(pops[i].mod()->children_size() == 0, "Lazy PopGroup m_Children must be 0");
        TEST_ASSERT(pops[i].mod()->vals_size() == 3, "Lazy PopGroup m_Vals must have 3 merged entries");
        TEST_ASSERT(detour_mod_value_lookup(pops[i].mod(), 10) == 35000LL, "Merged mod_id 10 == 35000");
        TEST_ASSERT(detour_mod_value_lookup(pops[i].mod(), 20) == 35000LL, "Merged mod_id 20 == 35000");
        TEST_ASSERT(detour_mod_value_lookup(pops[i].mod(), 30) == -5000LL, "Merged mod_id 30 == -5000");
    }

#if defined(__aarch64__) && defined(__APPLE__)
    // 2. Test ALL 12 naked AArch64 assembly thunks (slots 0..11) for X8 sret, X0..X7, D0..D7 & stack args!
    const uint64_t a2 = 0x1111222233334444ULL, a3 = 0x5555666677778888ULL;
    const uint64_t a4 = 0x9999AAAABBBBCCCCULL, a5 = 0xDDDDEEEEFFFF0001ULL;
    const uint64_t a6 = 0x0123456789ABCDEFULL, a7 = 0xFEDCBA9876543210ULL;
    const uint64_t st0 = 0xCAFEBABE12345678ULL, st1 = 0x0F0E0D0C0B0A0908ULL;
    const uint64_t fp_sum = 100ULL; // 1+2+3+4+10+20+25+35

    for (size_t slot = 0; slot < kNumTooltipReaderHooks; ++slot) {
        void* raw_thunk = get_tooltip_reader_thunk(slot);
        TEST_ASSERT(raw_thunk != nullptr, "Tooltip thunk must be non-null on arm64");
        MockPopGroup& pg = pops[slot];
        TEST_ASSERT(is_slot_currently_elided(static_cast<uint32_t>(slot)), "Slot must start elided");

        if (slot < 8u) {
            using ThunkX0Fn = Arm64SretString24 (*)(
                const void*, int32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                double, double, double, double, double, double, double, double, uint64_t, uint64_t);
            auto fn = reinterpret_cast<ThunkX0Fn>(raw_thunk);
            Arm64SretString24 res = fn(
                pg.mod(), 4200 + static_cast<int32_t>(slot), a2, a3, a4, a5, a6, a7,
                1.0, 2.0, 3.0, 4.0, 10.0, 20.0, 25.0, 35.0, st0, st1);
            const uint64_t exp_csum = a2 ^ a3 ^ a4 ^ a5 ^ a6 ^ a7 ^ fp_sum ^ st0 ^ (st1 << 1);
            TEST_ASSERT(res.magic == 0xA8524554BEEF0000ULL, "X8 sret magic corrupted (x0 thunk)");
            TEST_ASSERT(res.seen_children == 2, "m_Children was NOT materialized before orig tooltip reader!");
            TEST_ASSERT(res.seen_arg1 == 4200 + static_cast<int32_t>(slot), "X1 arg corrupted");
            TEST_ASSERT(res.checksum == exp_csum, "X2..X7 / D0..D7 / stack args corrupted (x0 thunk)");
        } else if (slot < 10u) {
            using ThunkX2Fn = Arm64SretString24 (*)(
                uint64_t, int32_t, const void*, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                double, double, double, double, double, double, double, double, uint64_t, uint64_t);
            auto fn = reinterpret_cast<ThunkX2Fn>(raw_thunk);
            Arm64SretString24 res = fn(
                a2, 5200 + static_cast<int32_t>(slot), pg.mod(), a3, a4, a5, a6, a7,
                1.0, 2.0, 3.0, 4.0, 10.0, 20.0, 25.0, 35.0, st0, st1);
            const uint64_t exp_csum = a2 ^ a3 ^ a4 ^ a5 ^ a6 ^ a7 ^ fp_sum ^ st0 ^ (st1 << 1);
            TEST_ASSERT(res.magic == 0xA8524554BEEF0002ULL, "X8 sret magic corrupted (x2 thunk)");
            TEST_ASSERT(res.seen_children == 2, "m_Children was NOT materialized (x2 thunk)!");
            TEST_ASSERT(res.seen_arg1 == 5200 + static_cast<int32_t>(slot), "X1 arg corrupted (x2 thunk)");
            TEST_ASSERT(res.checksum == exp_csum, "X0..X7 / D0..D7 / stack args corrupted (x2 thunk)");
        } else {
            using ThunkX3Fn = Arm64SretString24 (*)(
                uint64_t, int32_t, uint64_t, const void*, uint64_t, uint64_t, uint64_t, uint64_t,
                double, double, double, double, double, double, double, double, uint64_t, uint64_t);
            auto fn = reinterpret_cast<ThunkX3Fn>(raw_thunk);
            Arm64SretString24 res = fn(
                a2, 6200 + static_cast<int32_t>(slot), a3, pg.mod(), a4, a5, a6, a7,
                1.0, 2.0, 3.0, 4.0, 10.0, 20.0, 25.0, 35.0, st0, st1);
            const uint64_t exp_csum = a2 ^ a3 ^ a4 ^ a5 ^ a6 ^ a7 ^ fp_sum ^ st0 ^ (st1 << 1);
            TEST_ASSERT(res.magic == 0xA8524554BEEF0003ULL, "X8 sret magic corrupted (x3 thunk)");
            TEST_ASSERT(res.seen_children == 2, "m_Children was NOT materialized (x3 thunk)!");
            TEST_ASSERT(res.seen_arg1 == 6200 + static_cast<int32_t>(slot), "X1 arg corrupted (x3 thunk)");
            TEST_ASSERT(res.checksum == exp_csum, "X0..X7 / D0..D7 / stack args corrupted (x3 thunk)");
        }

        TEST_ASSERT(!is_slot_currently_elided(static_cast<uint32_t>(slot)),
                    "Slot must be marked materialized after tooltip read");
        TEST_ASSERT(pg.mod()->children_size() == 2, "Materialized m_Children must remain populated");
    }

    // 3. Mid-tick simulation drift protection: mutating planet_mod before UI tooltip hover
    //    must populate m_Children WITHOUT altering tick-latched m_Ids / m_Vals!
    {
        MockPopGroup& pg = pops[12];
        detour_rebuild_popgroup_mod(&pg, pg.node());
        TEST_ASSERT(is_slot_currently_elided(12u) && detour_mod_value_lookup(pg.mod(), 10) == 35000LL,
                    "Pre-drift lazy value");

        // Mutate upstream planet_mod mid-tick (+999000) before tooltip hover
        planet_mod.vals_data()[0].val += 999000LL;

        using ThunkX0Fn = Arm64SretString24 (*)(
            const void*, int32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
            double, double, double, double, double, double, double, double, uint64_t, uint64_t);
        auto fn0 = reinterpret_cast<ThunkX0Fn>(get_tooltip_reader_thunk(0u));
        Arm64SretString24 res = fn0(
            pg.mod(), 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        planet_mod.vals_data()[0].val -= 999000LL; // restore upstream

        TEST_ASSERT(res.seen_children == 2, "Mid-tick drift tooltip must still materialize m_Children");
        TEST_ASSERT(detour_mod_value_lookup(pg.mod(), 10) == 35000LL,
                    "UI tooltip hover must NOT alter tick-time simulation m_Vals!");
        TEST_ASSERT(get_stats_snapshot().lazy_sim_restores >= 1u, "Expected lazy_sim_restores increment");
    }

    // 4. Parent CModifier (m_nTrackDepth >= 1) importing lazy CPopGroup modifier auto-materializes src!
    {
        MockPopGroup& pg = pops[13];
        detour_rebuild_popgroup_mod(&pg, pg.node());
        TEST_ASSERT(is_slot_currently_elided(13u), "Slot 13 starts elided");

        MockArm64Modifier parent_mod;
        init_mock_mod(&parent_mod, false);
        parent_mod.track_depth() = 1;
        uint8_t parent_fl[24] = {};
        detour_add_modifier(&parent_mod, pg.mod(), parent_fl, kFixedScale, 0xFFFFFFFFu, 0u, nullptr);

        TEST_ASSERT(!is_slot_currently_elided(13u) && pg.mod()->children_size() == 2,
                    "AddModifier(track_depth>=1) must materialize lazy src CModifier");
        detour_mod_clear(&parent_mod, parent_fl);
        destroy_mock_mod(&parent_mod);
    }

    // 5. 8-Thread Apple M1 Pro Concurrent Rebuild + Tooltip Reader Stress Test
    {
        std::atomic<bool> start_flag{false};
        std::atomic<uint32_t> thread_errors{0u};
        std::vector<std::thread> threads;

        // 4 simulation worker threads rebuilding disjoint pop slices
        for (uint32_t t = 0; t < 4u; ++t) {
            threads.emplace_back([&, t]() {
                while (!start_flag.load(std::memory_order_acquire)) { std::this_thread::yield(); }
                for (int iter = 0; iter < 250; ++iter) {
                    const uint32_t idx = 16u + t * 2u + static_cast<uint32_t>(iter & 1);
                    mock_pthread_lock(pops[idx].mutex());
                    detour_rebuild_popgroup_mod(&pops[idx], pops[idx].node());
                    if (detour_mod_value_lookup(pops[idx].mod(), 10) != 35000LL) {
                        thread_errors.fetch_add(1u, std::memory_order_relaxed);
                    }
                    mock_pthread_unlock(pops[idx].mutex());
                }
            });
        }
        // 4 UI tooltip reader threads concurrently querying slots 16..23 across thunks 0..7
        for (uint32_t t = 0; t < 4u; ++t) {
            threads.emplace_back([&, t]() {
                using ThunkX0Fn = Arm64SretString24 (*)(
                    const void*, int32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                    double, double, double, double, double, double, double, double, uint64_t, uint64_t);
                auto fn = reinterpret_cast<ThunkX0Fn>(get_tooltip_reader_thunk(t));
                while (!start_flag.load(std::memory_order_acquire)) { std::this_thread::yield(); }
                for (int iter = 0; iter < 250; ++iter) {
                    const uint32_t idx = 16u + ((t * 2u + static_cast<uint32_t>(iter)) & 7u);
                    Arm64SretString24 r = fn(
                        pops[idx].mod(), 99, a2, a3, a4, a5, a6, a7,
                        1.0, 2.0, 3.0, 4.0, 10.0, 20.0, 25.0, 35.0, st0, st1);
                    if (r.magic != 0xA8524554BEEF0000ULL || r.seen_arg1 != 99) {
                        thread_errors.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            });
        }
        start_flag.store(true, std::memory_order_release);
        for (auto& th : threads) {
            th.join();
        }
        TEST_ASSERT(thread_errors.load() == 0u, "8-thread concurrent rebuild/tooltip stress test error");
    }
#endif

    const MacPopmodStatsSnapshot st = get_stats_snapshot();
    TEST_ASSERT(st.verify_mismatches == 0u, "Stage 8A verify_mismatches != 0");

    for (uint32_t i = 0; i < kNumPops; ++i) {
        detour_mod_clear(pops[i].mod(), pops[i].freelist());
        destroy_mock_mod(pops[i].mod());
        pthread_mutex_destroy(pops[i].mutex());
    }
    destroy_mock_mod(&planet_mod);
    destroy_mock_mod(&species_mod);
    cleanup_allocated_pooled_mods();
    shutdown_hermetic_test_mode();
    return true;
}

// ============================================================================
// Suite 6: All-or-Nothing Atomic Hook Group Gate & Read-Only Mach-O Binary Check
// ============================================================================

int g_fail_on_hook_index = -1;
int g_cur_hook_call      = 0;
const uint8_t* g_macho_arm64_slice = nullptr;
size_t         g_macho_arm64_size  = 0;
uintptr_t      g_fake_exe_base     = 0x200000000ULL;
int            g_macho_sig_matches = 0;

std::vector<uintptr_t> g_mock_active_hooks;

bool mock_install_detour(
    const char* name,
    uintptr_t target_addr,
    const uint8_t expected_sig[12],
    void* detour_fn,
    void** out_orig_trampoline)
{
    (void)name;
    const int call_idx = g_cur_hook_call++;
    if (g_fail_on_hook_index >= 0 && call_idx == g_fail_on_hook_index) {
        return false;
    }
    if (!detour_fn || !out_orig_trampoline || (target_addr & 3u) != 0u) {
        return false;
    }
    if (g_macho_arm64_slice) {
        const uintptr_t rva = target_addr - g_fake_exe_base;
        if (rva + 12u > g_macho_arm64_size) {
            return false;
        }
        if (std::memcmp(g_macho_arm64_slice + rva, expected_sig, 12u) != 0) {
            std::fprintf(stderr, "  [SIG MISMATCH] %s @ RVA 0x%08lx\n",
                         name, static_cast<unsigned long>(rva));
            return false;
        }
        ++g_macho_sig_matches;
    }
    g_mock_active_hooks.push_back(target_addr);
    *out_orig_trampoline = reinterpret_cast<void*>(target_addr);
    return true;
}

bool mock_uninstall_hook(uintptr_t target_addr) {
    if (!g_mock_active_hooks.empty() && g_mock_active_hooks.back() == target_addr) {
        g_mock_active_hooks.pop_back();
        return true;
    }
    for (auto it = g_mock_active_hooks.begin(); it != g_mock_active_hooks.end(); ++it) {
        if (*it == target_addr) {
            g_mock_active_hooks.erase(it);
            return true;
        }
    }
    return false;
}

bool test_atomic_group_gate_and_readonly_macho_sigs() {
    MacContext ctx{};
    ctx.exe_base        = g_fake_exe_base;
    ctx.topo            = {10u, 8u, 2u, 12582912ULL, 24000000ULL};
    ctx.log_fn          = nullptr;
    ctx.install_detour  = &mock_install_detour;
    ctx.apply_patch     = nullptr;
    ctx.uninstall_hook  = &mock_uninstall_hook;

    // 1. If 1 of the 12 tooltip readers fails (hook index 9 + 7 = 16 -> EconMult1),
    //    Stage 8A lazy child-tree elision MUST remain OFF (CPopGroup::RebuildMod not hooked)
    //    AND all prior hooks MUST roll back cleanly in reverse LIFO order with installed == false!
    g_macho_arm64_slice  = nullptr;
    g_cur_hook_call      = 0;
    g_fail_on_hook_index = 16;
    g_mock_active_hooks.clear();
    MacModuleStatus s_partial = init_opt_mac_popmod(ctx);
    TEST_ASSERT(s_partial.enabled && !s_partial.installed,
                "Partial hook failure must roll back leaf module and report installed=false");
    TEST_ASSERT(s_partial.hooks_ok == 0u && s_partial.hooks_failed == 1u && g_mock_active_hooks.empty(),
                "Expected full LIFO rollback of prior hooks (0 active) and 1 failed reader!");
    TEST_ASSERT(std::strstr(s_partial.detail, "lazy_tree=OFF(11/12 readers)") != nullptr,
                "All-or-nothing gate MUST keep lazy_tree=OFF when any tooltip reader fails!");
    shutdown_opt_mac_popmod();

    // 2. When all 12/12 tooltip readers succeed, all 22/22 hooks install and lazy_tree=ON!
    g_cur_hook_call      = 0;
    g_fail_on_hook_index = -1;
    g_mock_active_hooks.clear();
    MacModuleStatus s_full = init_opt_mac_popmod(ctx);
    TEST_ASSERT(s_full.installed && s_full.hooks_ok == 22u && s_full.hooks_failed == 0u &&
                g_mock_active_hooks.size() == 22u,
                "Expected 22/22 hooks ok");
    TEST_ASSERT(std::strstr(s_full.detail, "lazy_tree=ON(12/12 readers)") != nullptr,
                "Expected lazy_tree=ON(12/12 readers)");
    shutdown_opt_mac_popmod();
    g_mock_active_hooks.clear();

#if defined(__APPLE__)
    // 3. Optional READ-ONLY byte verification against local Steam Stellaris Mach-O on M1 Pro
    //    (NEVER executes Stellaris.app; strictly fopen("rb") + fread + fclose!)
    const char* home = std::getenv("HOME");
    if (home && home[0]) {
        char path[1024];
        std::snprintf(path, sizeof(path),
                      "%s/Library/Application Support/Steam/steamapps/common/Stellaris/"
                      "stellaris.app/Contents/MacOS/stellaris",
                      home);
        FILE* fp = std::fopen(path, "rb");
        if (fp) {
            std::fseek(fp, 0, SEEK_END);
            const long fsz = std::ftell(fp);
            std::fseek(fp, 0, SEEK_SET);
            if (fsz > 50000000L) {
                std::vector<uint8_t> bin(static_cast<size_t>(fsz));
                const size_t nread = std::fread(bin.data(), 1u, bin.size(), fp);
                std::fclose(fp);
                fp = nullptr;

                if (nread == bin.size()) {
                    const uint8_t* arm64_base = nullptr;
                    size_t         arm64_len  = 0;
                    const uint32_t magic = *reinterpret_cast<const uint32_t*>(bin.data());
                    if (magic == MH_MAGIC_64) {
                        arm64_base = bin.data();
                        arm64_len  = bin.size();
                    } else if (magic == FAT_CIGAM || magic == FAT_MAGIC) {
                        const auto* fh = reinterpret_cast<const fat_header*>(bin.data());
                        const uint32_t narch = OSSwapBigToHostInt32(fh->nfat_arch);
                        const auto* archs = reinterpret_cast<const fat_arch*>(bin.data() + sizeof(fat_header));
                        for (uint32_t a = 0; a < narch; ++a) {
                            const cpu_type_t ctype = static_cast<cpu_type_t>(OSSwapBigToHostInt32(archs[a].cputype));
                            if (ctype == CPU_TYPE_ARM64) {
                                const uint32_t off = OSSwapBigToHostInt32(archs[a].offset);
                                const uint32_t sz  = OSSwapBigToHostInt32(archs[a].size);
                                if (static_cast<size_t>(off) + static_cast<size_t>(sz) <= bin.size()) {
                                    arm64_base = bin.data() + off;
                                    arm64_len  = sz;
                                }
                                break;
                            }
                        }
                    }

                    if (arm64_base && arm64_len > 0x02C00000u) {
                        // Check LC_UUID matches v4.6.2 (9281) before verifying 22 hook prologues
                        const auto* mh = reinterpret_cast<const mach_header_64*>(arm64_base);
                        const uint8_t* cmd_ptr = arm64_base + sizeof(mach_header_64);
                        bool uuid_matches_v462 = false;
                        for (uint32_t c = 0; c < mh->ncmds; ++c) {
                            const auto* lc = reinterpret_cast<const load_command*>(cmd_ptr);
                            if (lc->cmd == LC_UUID) {
                                const auto* uc = reinterpret_cast<const uuid_command*>(cmd_ptr);
                                if (std::memcmp(uc->uuid, kStellarisV462Arm64Uuid, 16u) == 0) {
                                    uuid_matches_v462 = true;
                                }
                                break;
                            }
                            cmd_ptr += lc->cmdsize;
                        }

                        if (uuid_matches_v462) {
                            g_macho_arm64_slice  = arm64_base;
                            g_macho_arm64_size   = arm64_len;
                            g_macho_sig_matches  = 0;
                            g_cur_hook_call      = 0;
                            g_fail_on_hook_index = -1;
                            MacModuleStatus s_bin = init_opt_mac_popmod(ctx);
                            shutdown_opt_mac_popmod();
                            g_macho_arm64_slice = nullptr;

                            TEST_ASSERT(s_bin.hooks_ok == 22u && g_macho_sig_matches == 22,
                                        "Live M1 Pro Stellaris v4.6.2 arm64 Mach-O signature mismatch!");
                            std::printf("  [INFO] Verified 22/22 12-byte arm64 signatures against real M1 Pro Mach-O!\n");
                        }
                    }
                }
            }
            if (fp) {
                std::fclose(fp);
            }
        }
    }
#endif

    return true;
}

} // namespace

int main() {
    std::printf("=== Stage M3A: macOS arm64 NEON PopMod & Stage 8A Lazy Tree Test Suite ===\n");
    RUN_SUITE(test_neon_single_id_exhaustive);
    RUN_SUITE(test_neon_dual_id_exhaustive);
    RUN_SUITE(test_ship_dual_lookup_and_single_lookup_fuzz);
    RUN_SUITE(test_cmodifier_and_node_neon_kernels);
    RUN_SUITE(test_stage8a_lazy_tree_and_aapcs64_x8_thunks);
    RUN_SUITE(test_atomic_group_gate_and_readonly_macho_sigs);

    std::printf("=== Summary: %d/6 suites passed, %d failed ===\n", g_tests_passed, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
