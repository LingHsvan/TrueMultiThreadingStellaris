#include "opt_allocator.h"
#include "pal/pal_env.h"
#include "pal/pal_platform.h"

#include <mimalloc.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <malloc/malloc.h>
#include <new>
#include <pthread.h>
#include <unistd.h>

extern "C" {
void* malloc(size_t size);
void* calloc(size_t count, size_t size);
void* realloc(void* ptr, size_t new_size);
void  free(void* ptr);
int   posix_memalign(void** memptr, size_t alignment, size_t size);
void* aligned_alloc(size_t alignment, size_t size);
void* valloc(size_t size);
size_t malloc_size(const void* ptr);
}

namespace mts {

namespace {

constexpr uint32_t kMaxAllocStatSlots = 128u;

// Align each thread's stats slot to Apple Silicon 128B L1/L2 cache line
// to avoid false sharing across concurrent workers. Uses pthread_key_t
// (direct tpidrro_el0 TSD) instead of `thread_local` so Mach-O TLV init
// never triggers recursive malloc during DYLD_INTERPOSE.
struct alignas(MTS_CACHELINE_SIZE) AllocThreadSlot {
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
static_assert(sizeof(AllocThreadSlot) == MTS_CACHELINE_SIZE, "AllocThreadSlot must match cache line size");

struct alignas(MTS_CACHELINE_SIZE) AllocOverflowStats {
    std::atomic<uint64_t> mi_allocs{0};
    std::atomic<uint64_t> mi_callocs{0};
    std::atomic<uint64_t> mi_reallocs{0};
    std::atomic<uint64_t> fallback_reallocs{0};
    std::atomic<uint64_t> mi_frees{0};
    std::atomic<uint64_t> fallback_frees{0};
    std::atomic<uint64_t> mi_msizes{0};
    std::atomic<uint64_t> mi_aligned_allocs{0};
    std::atomic<uint64_t> mi_aligned_frees{0};
    std::atomic<uint64_t> fallback_aligned_frees{0};
};

AllocThreadSlot       g_alloc_slots[kMaxAllocStatSlots]{};
AllocOverflowStats    g_overflow_stats{};
std::atomic<uint32_t> g_next_stat_slot{0u};
std::atomic<bool>     g_stat_key_init_attempted{false};
std::atomic<bool>     g_stat_key_ready{false};
pthread_key_t         g_stat_key{};
void* const           kOverflowSentinel = reinterpret_cast<void*>(uintptr_t{1});

// Safe pass-through gates:
// - `g_alloc_active` stays false until init_opt_allocator(ctx) enables it.
// - `g_mi_ever_used` flips true immediately before activation and is NEVER cleared,
//   so dual-heap free/realloc/malloc_size keep routing safely through teardown.
std::atomic<bool> g_alloc_active{false};
std::atomic<bool> g_mi_ever_used{false};
bool              g_enabled       = false;
bool              g_installed     = false;
bool              g_zone_reg      = false;
long              g_purge_delay   = 2000L;
MtLogFn           g_log_fn        = nullptr;

void ensure_stat_key_initialized() noexcept {
    bool expected = false;
    if (g_stat_key_init_attempted.compare_exchange_strong(
            expected, true, std::memory_order_acq_rel)) {
        if (::pthread_key_create(&g_stat_key, nullptr) == 0) {
            g_stat_key_ready.store(true, std::memory_order_release);
        }
    }
}

inline AllocThreadSlot* get_stat_slot() noexcept {
    if (__builtin_expect(!g_stat_key_ready.load(std::memory_order_acquire), 0)) {
        return nullptr;
    }
    void* raw = ::pthread_getspecific(g_stat_key);
    if (__builtin_expect(raw != nullptr, 1)) {
        return (raw == kOverflowSentinel) ? nullptr : static_cast<AllocThreadSlot*>(raw);
    }
    uint32_t cur = g_next_stat_slot.load(std::memory_order_relaxed);
    while (cur < kMaxAllocStatSlots) {
        if (g_next_stat_slot.compare_exchange_weak(
                cur, cur + 1u, std::memory_order_acq_rel, std::memory_order_relaxed)) {
            AllocThreadSlot* slot = &g_alloc_slots[cur];
            if (::pthread_setspecific(g_stat_key, slot) != 0) {
                return nullptr;
            }
            return slot;
        }
    }
    (void)::pthread_setspecific(g_stat_key, kOverflowSentinel);
    return nullptr;
}

#define MTS_STAT_INC(field)                                                             \
    do {                                                                                \
        if (AllocThreadSlot* _mts_s = get_stat_slot()) {                                \
            __atomic_store_n(&_mts_s->field, _mts_s->field + 1u, __ATOMIC_RELAXED);     \
        } else {                                                                        \
            g_overflow_stats.field.fetch_add(1u, std::memory_order_relaxed);            \
        }                                                                               \
    } while (0)

template <typename... Args>
void alloc_logf(const char* fmt, Args... args) {
    MtLogFn fn = g_log_fn;
    if (fn) {
        fn(fmt, args...);
    }
}

// ============================================================================
// Companion malloc_zone_t (never hijacks zone 0; rescues libSystem/CoreFoundation
// malloc_zone_from_ptr lookups for mimalloc-allocated pointers).
// ============================================================================
size_t mi_zone_size(malloc_zone_t* /*zone*/, const void* p) noexcept {
    if (!p || !g_mi_ever_used.load(std::memory_order_acquire)) {
        return 0u;
    }
    if (!mi_is_in_heap_region(p)) {
        return 0u;
    }
    return mi_usable_size(p);
}

void* mi_zone_malloc(malloc_zone_t* /*zone*/, size_t size) noexcept {
    return mi_malloc(size);
}

void* mi_zone_calloc(malloc_zone_t* /*zone*/, size_t count, size_t size) noexcept {
    return mi_calloc(count, size);
}

void* mi_zone_valloc(malloc_zone_t* /*zone*/, size_t size) noexcept {
    return mi_malloc_aligned(size, MTS_PAGE_SIZE);
}

void mi_zone_free(malloc_zone_t* /*zone*/, void* p) noexcept {
    if (!p) return;
    if (g_mi_ever_used.load(std::memory_order_acquire) && mi_is_in_heap_region(p)) {
        mi_free(p);
    }
}

void* mi_zone_realloc(malloc_zone_t* /*zone*/, void* p, size_t newsize) noexcept {
    if (!p) return mi_malloc(newsize);
    if (g_mi_ever_used.load(std::memory_order_acquire) && mi_is_in_heap_region(p)) {
        return mi_realloc(p, newsize);
    }
    return nullptr;
}

void mi_zone_destroy(malloc_zone_t* /*zone*/) noexcept {}

unsigned mi_zone_batch_malloc(malloc_zone_t* zone, size_t size, void** ps, unsigned count) noexcept {
    unsigned i = 0;
    for (; i < count; ++i) {
        ps[i] = mi_zone_malloc(zone, size);
        if (!ps[i]) break;
    }
    return i;
}

void mi_zone_batch_free(malloc_zone_t* zone, void** ps, unsigned count) noexcept {
    for (unsigned i = 0; i < count; ++i) {
        mi_zone_free(zone, ps[i]);
        ps[i] = nullptr;
    }
}

void* mi_zone_memalign(malloc_zone_t* /*zone*/, size_t alignment, size_t size) noexcept {
    return mi_malloc_aligned(size, alignment);
}

void mi_zone_free_definite_size(malloc_zone_t* zone, void* p, size_t /*size*/) noexcept {
    mi_zone_free(zone, p);
}

size_t mi_zone_pressure_relief(malloc_zone_t* /*zone*/, size_t /*goal*/) noexcept {
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        mi_collect(false);
    }
    return 0u;
}

boolean_t mi_zone_claimed_address(malloc_zone_t* /*zone*/, void* p) noexcept {
    return (g_mi_ever_used.load(std::memory_order_acquire) && mi_is_in_heap_region(p)) ? 1 : 0;
}

kern_return_t mi_intro_enumerator(task_t, void*, unsigned, vm_address_t, memory_reader_t, vm_range_recorder_t) noexcept {
    return KERN_SUCCESS;
}

size_t mi_intro_good_size(malloc_zone_t*, size_t size) noexcept {
    return mi_good_size(size);
}

boolean_t mi_intro_check(malloc_zone_t*) noexcept { return 1; }
void mi_intro_print(malloc_zone_t*, boolean_t) noexcept {}
void mi_intro_log(malloc_zone_t*, void*) noexcept {}
void mi_intro_force_lock(malloc_zone_t*) noexcept {}
void mi_intro_force_unlock(malloc_zone_t*) noexcept {}
void mi_intro_statistics(malloc_zone_t*, malloc_statistics_t* stats) noexcept {
    if (stats) std::memset(stats, 0, sizeof(*stats));
}
boolean_t mi_intro_zone_locked(malloc_zone_t*) noexcept { return 0; }

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wc99-extensions"
#pragma clang diagnostic ignored "-Wmissing-field-initializers"

malloc_introspection_t g_mi_introspect = {
    .enumerator   = &mi_intro_enumerator,
    .good_size    = &mi_intro_good_size,
    .check        = &mi_intro_check,
    .print        = &mi_intro_print,
    .log          = &mi_intro_log,
    .force_lock   = &mi_intro_force_lock,
    .force_unlock = &mi_intro_force_unlock,
    .statistics   = &mi_intro_statistics,
    .zone_locked  = &mi_intro_zone_locked,
};

malloc_zone_t g_mi_zone = {
    .size               = &mi_zone_size,
    .malloc             = &mi_zone_malloc,
    .calloc             = &mi_zone_calloc,
    .valloc             = &mi_zone_valloc,
    .free               = &mi_zone_free,
    .realloc            = &mi_zone_realloc,
    .destroy            = &mi_zone_destroy,
    .zone_name          = "stellaris_mt_mimalloc",
    .batch_malloc       = &mi_zone_batch_malloc,
    .batch_free         = &mi_zone_batch_free,
    .introspect         = &g_mi_introspect,
    .version            = 10,
    .memalign           = &mi_zone_memalign,
    .free_definite_size = &mi_zone_free_definite_size,
    .pressure_relief    = &mi_zone_pressure_relief,
    .claimed_address    = &mi_zone_claimed_address,
};

#pragma clang diagnostic pop

// ============================================================================
// Dual-Heap Safe Interpose Wrappers (C + C++ operators)
// ============================================================================
inline bool is_mi_ptr(const void* p) noexcept {
    return p != nullptr && g_mi_ever_used.load(std::memory_order_acquire) && mi_is_in_heap_region(p);
}

void* mts_malloc(size_t size) noexcept {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::malloc(size);
    }
    MTS_STAT_INC(mi_allocs);
    return mi_malloc(size);
}

void* mts_calloc(size_t count, size_t size) noexcept {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::calloc(count, size);
    }
    MTS_STAT_INC(mi_callocs);
    return mi_calloc(count, size);
}

void* mts_realloc(void* ptr, size_t new_size) noexcept {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        if (is_mi_ptr(ptr)) {
            MTS_STAT_INC(mi_reallocs);
            return mi_realloc(ptr, new_size);
        }
        return ::realloc(ptr, new_size);
    }
    if (!ptr) {
        MTS_STAT_INC(mi_reallocs);
        return mi_malloc(new_size);
    }
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_reallocs);
        return mi_realloc(ptr, new_size);
    }
    MTS_STAT_INC(fallback_reallocs);
    return ::realloc(ptr, new_size);
}

void mts_free(void* ptr) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_frees);
    }
    ::free(ptr);
}

int mts_posix_memalign(void** memptr, size_t alignment, size_t size) noexcept {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::posix_memalign(memptr, alignment, size);
    }
    if (!memptr) return EINVAL;
    if (alignment < sizeof(void*) || (alignment & (alignment - 1u)) != 0u) {
        return EINVAL;
    }
    void* p = mi_malloc_aligned(size ? size : 1u, alignment);
    if (!p) return ENOMEM;
    MTS_STAT_INC(mi_aligned_allocs);
    *memptr = p;
    return 0;
}

void* mts_aligned_alloc(size_t alignment, size_t size) noexcept {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::aligned_alloc(alignment, size);
    }
    if (alignment == 0u || (alignment & (alignment - 1u)) != 0u) {
        errno = EINVAL;
        return nullptr;
    }
    const size_t eff = (alignment < sizeof(void*)) ? sizeof(void*) : alignment;
    void* p = mi_malloc_aligned(size ? size : 1u, eff);
    if (p) {
        MTS_STAT_INC(mi_aligned_allocs);
    }
    return p;
}

void* mts_valloc(size_t size) noexcept {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::valloc(size);
    }
    MTS_STAT_INC(mi_aligned_allocs);
    return mi_malloc_aligned(size ? size : 1u, MTS_PAGE_SIZE);
}

size_t mts_malloc_size(const void* ptr) noexcept {
    if (!ptr) return 0u;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_msizes);
        return mi_usable_size(ptr);
    }
    return ::malloc_size(ptr);
}

// C++ operator new / delete wrappers matching stellaris's imported symbols
void* mts_op_new(size_t size) {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::operator new(size);
    }
    void* p = mi_malloc(size ? size : 1u);
    if (p) {
        MTS_STAT_INC(mi_allocs);
        return p;
    }
    return ::operator new(size);
}

void* mts_op_new_arr(size_t size) {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::operator new[](size);
    }
    void* p = mi_malloc(size ? size : 1u);
    if (p) {
        MTS_STAT_INC(mi_allocs);
        return p;
    }
    return ::operator new[](size);
}

void* mts_op_new_aligned(size_t size, std::align_val_t align) {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::operator new(size, align);
    }
    const size_t a = static_cast<size_t>(align);
    const size_t eff = (a < sizeof(void*)) ? sizeof(void*) : a;
    void* p = mi_malloc_aligned(size ? size : 1u, eff);
    if (p) {
        MTS_STAT_INC(mi_aligned_allocs);
        return p;
    }
    return ::operator new(size, align);
}

void* mts_op_new_arr_aligned(size_t size, std::align_val_t align) {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::operator new[](size, align);
    }
    const size_t a = static_cast<size_t>(align);
    const size_t eff = (a < sizeof(void*)) ? sizeof(void*) : a;
    void* p = mi_malloc_aligned(size ? size : 1u, eff);
    if (p) {
        MTS_STAT_INC(mi_aligned_allocs);
        return p;
    }
    return ::operator new[](size, align);
}

void* mts_op_new_nothrow(size_t size, const std::nothrow_t& nt) noexcept {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::operator new(size, nt);
    }
    void* p = mi_malloc(size ? size : 1u);
    if (p) MTS_STAT_INC(mi_allocs);
    return p;
}

void* mts_op_new_arr_nothrow(size_t size, const std::nothrow_t& nt) noexcept {
    if (!g_alloc_active.load(std::memory_order_acquire)) {
        return ::operator new[](size, nt);
    }
    void* p = mi_malloc(size ? size : 1u);
    if (p) MTS_STAT_INC(mi_allocs);
    return p;
}

void mts_op_delete(void* ptr) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_frees);
    }
    ::operator delete(ptr);
}

void mts_op_delete_arr(void* ptr) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_frees);
    }
    ::operator delete[](ptr);
}

void mts_op_delete_aligned(void* ptr, std::align_val_t align) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_aligned_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_aligned_frees);
    }
    ::operator delete(ptr, align);
}

void mts_op_delete_arr_aligned(void* ptr, std::align_val_t align) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_aligned_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_aligned_frees);
    }
    ::operator delete[](ptr, align);
}

void mts_op_delete_nothrow(void* ptr, const std::nothrow_t& nt) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_frees);
    }
    ::operator delete(ptr, nt);
}

void mts_op_delete_arr_nothrow(void* ptr, const std::nothrow_t& nt) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_frees);
    }
    ::operator delete[](ptr, nt);
}

void mts_op_delete_aligned_nothrow(void* ptr, std::align_val_t align, const std::nothrow_t& nt) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_aligned_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_aligned_frees);
    }
    ::operator delete(ptr, align, nt);
}

void mts_op_delete_arr_aligned_nothrow(void* ptr, std::align_val_t align, const std::nothrow_t& nt) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_aligned_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_aligned_frees);
    }
    ::operator delete[](ptr, align, nt);
}

void mts_op_delete_sized(void* ptr, std::size_t size) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_frees);
    }
    ::operator delete(ptr, size);
}

void mts_op_delete_arr_sized(void* ptr, std::size_t size) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_frees);
    }
    ::operator delete[](ptr, size);
}

void mts_op_delete_sized_aligned(void* ptr, std::size_t size, std::align_val_t align) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_aligned_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_aligned_frees);
    }
    ::operator delete(ptr, size, align);
}

void mts_op_delete_arr_sized_aligned(void* ptr, std::size_t size, std::align_val_t align) noexcept {
    if (!ptr) return;
    if (is_mi_ptr(ptr)) {
        MTS_STAT_INC(mi_aligned_frees);
        mi_free(ptr);
        return;
    }
    if (g_mi_ever_used.load(std::memory_order_acquire)) {
        MTS_STAT_INC(fallback_aligned_frees);
    }
    ::operator delete[](ptr, size, align);
}

struct MtsInterposeEntry {
    const void* replacement;
    const void* target;
};

#define MTS_INTERPOSE_ENTRY(rep, tgt) { reinterpret_cast<const void*>(rep), reinterpret_cast<const void*>(tgt) }

using OpNewFn                  = void* (*)(size_t);
using OpNewAlignedFn           = void* (*)(size_t, std::align_val_t);
using OpNewNothrowFn           = void* (*)(size_t, const std::nothrow_t&);
using OpDeleteFn               = void  (*)(void*);
using OpDeleteAlignedFn        = void  (*)(void*, std::align_val_t);
using OpDeleteNothrowFn        = void  (*)(void*, const std::nothrow_t&);
using OpDeleteAlignedNothrowFn = void  (*)(void*, std::align_val_t, const std::nothrow_t&);
using OpDeleteSizedFn          = void  (*)(void*, std::size_t);
using OpDeleteSizedAlignedFn   = void  (*)(void*, std::size_t, std::align_val_t);

__attribute__((used))
static const MtsInterposeEntry g_mts_interposes[] __attribute__((section("__DATA,__interpose"))) = {
    MTS_INTERPOSE_ENTRY(&mts_malloc,         &::malloc),
    MTS_INTERPOSE_ENTRY(&mts_calloc,         &::calloc),
    MTS_INTERPOSE_ENTRY(&mts_realloc,        &::realloc),
    MTS_INTERPOSE_ENTRY(&mts_free,           &::free),
    MTS_INTERPOSE_ENTRY(&mts_posix_memalign, &::posix_memalign),
    MTS_INTERPOSE_ENTRY(&mts_aligned_alloc,  &::aligned_alloc),
    MTS_INTERPOSE_ENTRY(&mts_valloc,         &::valloc),
    MTS_INTERPOSE_ENTRY(&mts_malloc_size,    &::malloc_size),

    MTS_INTERPOSE_ENTRY(static_cast<OpNewFn>(&mts_op_new),
                        static_cast<OpNewFn>(&::operator new)),
    MTS_INTERPOSE_ENTRY(static_cast<OpNewFn>(&mts_op_new_arr),
                        static_cast<OpNewFn>(&::operator new[])),
    MTS_INTERPOSE_ENTRY(static_cast<OpNewAlignedFn>(&mts_op_new_aligned),
                        static_cast<OpNewAlignedFn>(&::operator new)),
    MTS_INTERPOSE_ENTRY(static_cast<OpNewAlignedFn>(&mts_op_new_arr_aligned),
                        static_cast<OpNewAlignedFn>(&::operator new[])),
    MTS_INTERPOSE_ENTRY(static_cast<OpNewNothrowFn>(&mts_op_new_nothrow),
                        static_cast<OpNewNothrowFn>(&::operator new)),
    MTS_INTERPOSE_ENTRY(static_cast<OpNewNothrowFn>(&mts_op_new_arr_nothrow),
                        static_cast<OpNewNothrowFn>(&::operator new[])),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteFn>(&mts_op_delete),
                        static_cast<OpDeleteFn>(&::operator delete)),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteFn>(&mts_op_delete_arr),
                        static_cast<OpDeleteFn>(&::operator delete[])),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteAlignedFn>(&mts_op_delete_aligned),
                        static_cast<OpDeleteAlignedFn>(&::operator delete)),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteAlignedFn>(&mts_op_delete_arr_aligned),
                        static_cast<OpDeleteAlignedFn>(&::operator delete[])),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteNothrowFn>(&mts_op_delete_nothrow),
                        static_cast<OpDeleteNothrowFn>(&::operator delete)),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteNothrowFn>(&mts_op_delete_arr_nothrow),
                        static_cast<OpDeleteNothrowFn>(&::operator delete[])),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteAlignedNothrowFn>(&mts_op_delete_aligned_nothrow),
                        static_cast<OpDeleteAlignedNothrowFn>(&::operator delete)),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteAlignedNothrowFn>(&mts_op_delete_arr_aligned_nothrow),
                        static_cast<OpDeleteAlignedNothrowFn>(&::operator delete[])),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteSizedFn>(&mts_op_delete_sized),
                        static_cast<OpDeleteSizedFn>(&::operator delete)),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteSizedFn>(&mts_op_delete_arr_sized),
                        static_cast<OpDeleteSizedFn>(&::operator delete[])),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteSizedAlignedFn>(&mts_op_delete_sized_aligned),
                        static_cast<OpDeleteSizedAlignedFn>(&::operator delete)),
    MTS_INTERPOSE_ENTRY(static_cast<OpDeleteSizedAlignedFn>(&mts_op_delete_arr_sized_aligned),
                        static_cast<OpDeleteSizedAlignedFn>(&::operator delete[])),
};

constexpr uint32_t kInterposeCount = static_cast<uint32_t>(MTS_COUNTOF(g_mts_interposes));

} // namespace

const AllocatorHookSpec* get_stellaris_allocator_hook_specs(size_t* out_count) {
    if (out_count) *out_count = 0u;
    return nullptr;
}

AllocatorStatsSnapshot get_opt_allocator_stats() {
    AllocatorStatsSnapshot snap{};
    snap.enabled          = g_enabled;
    snap.installed        = g_installed;
    snap.hooks_installed  = g_installed ? kInterposeCount : 0u;
    snap.hooks_failed     = 0u;
    snap.mimalloc_version = mi_version();
    snap.purge_delay_ms   = g_purge_delay;

    const uint32_t used_slots = std::min(g_next_stat_slot.load(std::memory_order_acquire), kMaxAllocStatSlots);
    for (uint32_t i = 0; i < used_slots; ++i) {
        const auto& s = g_alloc_slots[i];
        snap.mi_allocs              += __atomic_load_n(&s.mi_allocs, __ATOMIC_RELAXED);
        snap.mi_callocs             += __atomic_load_n(&s.mi_callocs, __ATOMIC_RELAXED);
        snap.mi_reallocs            += __atomic_load_n(&s.mi_reallocs, __ATOMIC_RELAXED);
        snap.fallback_reallocs      += __atomic_load_n(&s.fallback_reallocs, __ATOMIC_RELAXED);
        snap.mi_frees               += __atomic_load_n(&s.mi_frees, __ATOMIC_RELAXED);
        snap.fallback_frees         += __atomic_load_n(&s.fallback_frees, __ATOMIC_RELAXED);
        snap.mi_msizes              += __atomic_load_n(&s.mi_msizes, __ATOMIC_RELAXED);
        snap.mi_aligned_allocs      += __atomic_load_n(&s.mi_aligned_allocs, __ATOMIC_RELAXED);
        snap.mi_aligned_frees       += __atomic_load_n(&s.mi_aligned_frees, __ATOMIC_RELAXED);
        snap.fallback_aligned_frees += __atomic_load_n(&s.fallback_aligned_frees, __ATOMIC_RELAXED);
    }

    snap.mi_allocs              += g_overflow_stats.mi_allocs.load(std::memory_order_relaxed);
    snap.mi_callocs             += g_overflow_stats.mi_callocs.load(std::memory_order_relaxed);
    snap.mi_reallocs            += g_overflow_stats.mi_reallocs.load(std::memory_order_relaxed);
    snap.fallback_reallocs      += g_overflow_stats.fallback_reallocs.load(std::memory_order_relaxed);
    snap.mi_frees               += g_overflow_stats.mi_frees.load(std::memory_order_relaxed);
    snap.fallback_frees         += g_overflow_stats.fallback_frees.load(std::memory_order_relaxed);
    snap.mi_msizes              += g_overflow_stats.mi_msizes.load(std::memory_order_relaxed);
    snap.mi_aligned_allocs      += g_overflow_stats.mi_aligned_allocs.load(std::memory_order_relaxed);
    snap.mi_aligned_frees       += g_overflow_stats.mi_aligned_frees.load(std::memory_order_relaxed);
    snap.fallback_aligned_frees += g_overflow_stats.fallback_aligned_frees.load(std::memory_order_relaxed);
    return snap;
}

OptModuleResult init_opt_allocator(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "allocator";
    g_log_fn = ctx.log_fn;

    g_enabled = mts_env_bool("MTS_OPT_ALLOCATOR", false);
    if (!g_enabled) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_ALLOCATOR=0)");
        return res;
    }

    char purge_buf[64] = {};
    int purge_ms = 2000;
    if (mts_env_get("MTS_ALLOC_PURGE_DELAY", purge_buf, sizeof(purge_buf)) && purge_buf[0] != '\0') {
        purge_ms = mts_env_int("MTS_ALLOC_PURGE_DELAY", 2000);
    } else if (mts_env_get("MTS_ALLOCATOR_PURGE_MS", purge_buf, sizeof(purge_buf)) && purge_buf[0] != '\0') {
        purge_ms = mts_env_int("MTS_ALLOCATOR_PURGE_MS", 2000);
    }
    if (purge_ms < -1) purge_ms = -1;
    if (purge_ms > 60000) purge_ms = 60000;
    g_purge_delay = static_cast<long>(purge_ms);

    mi_option_set(mi_option_destroy_on_exit, 0);
    mi_option_set(mi_option_purge_delay, g_purge_delay);

    ensure_stat_key_initialized();

    if (!g_zone_reg) {
        ::malloc_zone_register(&g_mi_zone);
        g_zone_reg = true;
    }

    g_mi_ever_used.store(true, std::memory_order_release);
    g_alloc_active.store(true, std::memory_order_release);
    g_installed = true;

    const int ver = mi_version();
    alloc_logf("ALLOCATOR macOS ready: mimalloc v%d.%d.%d interpose=%u companion_zone=1 purge_delay=%ldms",
               ver / 100, (ver % 100) / 10, ver % 10, kInterposeCount, g_purge_delay);

    res.enabled   = true;
    res.installed = true;
    res.hooks_ok  = kInterposeCount;
    std::snprintf(res.summary, sizeof(res.summary),
                  "mimalloc v%d.%d.%d (__DATA,__interpose + companion zone, purge=%ldms)",
                  ver / 100, (ver % 100) / 10, ver % 10, g_purge_delay);
    return res;
}

void shutdown_opt_allocator(bool process_terminating) {
    if (!g_installed) return;
    if (process_terminating) {
        g_alloc_active.store(false, std::memory_order_release);
        // Value > 1 skips _mi_auto_process_done() during exit C++ static teardown.
        mi_option_set(mi_option_destroy_on_exit, 2);
        return;
    }
    g_alloc_active.store(false, std::memory_order_release);
    g_installed = false;
}

void append_opt_allocator_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    const AllocatorStatsSnapshot s = get_opt_allocator_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"installed\": %s, \"hooks_installed\": %u, \"hooks_failed\": %u, "
        "\"mimalloc_version\": %d, \"purge_delay_ms\": %ld, "
        "\"mi_allocs\": %llu, \"mi_callocs\": %llu, \"mi_reallocs\": %llu, "
        "\"fallback_reallocs\": %llu, \"mi_frees\": %llu, \"fallback_frees\": %llu, "
        "\"mi_msizes\": %llu, \"mi_aligned_allocs\": %llu, \"mi_aligned_frees\": %llu, "
        "\"fallback_aligned_frees\": %llu}",
        s.installed ? "true" : "false",
        s.hooks_installed,
        s.hooks_failed,
        s.mimalloc_version,
        s.purge_delay_ms,
        static_cast<unsigned long long>(s.mi_allocs),
        static_cast<unsigned long long>(s.mi_callocs),
        static_cast<unsigned long long>(s.mi_reallocs),
        static_cast<unsigned long long>(s.fallback_reallocs),
        static_cast<unsigned long long>(s.mi_frees),
        static_cast<unsigned long long>(s.fallback_frees),
        static_cast<unsigned long long>(s.mi_msizes),
        static_cast<unsigned long long>(s.mi_aligned_allocs),
        static_cast<unsigned long long>(s.mi_aligned_frees),
        static_cast<unsigned long long>(s.fallback_aligned_frees));
}

OptModuleResult init_opt_allocator_for_test(const AllocatorCustomTargets&, int, MtLogFn) {
    return OptModuleResult{};
}

void reset_opt_allocator_for_test() {}

} // namespace mts
