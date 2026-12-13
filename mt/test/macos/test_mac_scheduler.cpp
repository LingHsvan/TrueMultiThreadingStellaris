#include "../../src/macos/opt_mac_scheduler.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <mutex>
#include <new>
#include <pthread.h>
#include <pthread/qos.h>
#include <string>
#include <strings.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

// Weak fallbacks for standalone test builds when mac_config.cpp is not linked.
// Overridden automatically by mac_config.cpp under `mt/build_macos.sh --test`.
namespace mts::mac {

__attribute__((weak)) bool mac_env_bool(const char* name, bool default_val) {
    if (!name) return default_val;
    const char* v = std::getenv(name);
    if (!v || !*v) return default_val;
    if (std::strcmp(v, "1") == 0 || ::strcasecmp(v, "true") == 0 ||
        ::strcasecmp(v, "yes") == 0 || ::strcasecmp(v, "on") == 0) {
        return true;
    }
    if (std::strcmp(v, "0") == 0 || ::strcasecmp(v, "false") == 0 ||
        ::strcasecmp(v, "no") == 0 || ::strcasecmp(v, "off") == 0) {
        return false;
    }
    return default_val;
}

__attribute__((weak)) int mac_env_int(const char* name, int default_val) {
    if (!name) return default_val;
    const char* v = std::getenv(name);
    if (!v || !*v) return default_val;
    char* end = nullptr;
    const long parsed = std::strtol(v, &end, 10);
    if (end == v) return default_val;
    return static_cast<int>(parsed);
}

} // namespace mts::mac

namespace {

using namespace mts::mac;

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (cond) {                                                                \
            ++g_pass;                                                              \
        } else {                                                                   \
            ++g_fail;                                                              \
            std::printf("  [FAIL] %s (line %d)\n", msg, __LINE__);                 \
        }                                                                          \
    } while (0)

inline uint32_t bswap32_u(uint32_t x) noexcept {
    return __builtin_bswap32(x);
}

inline uint32_t rd_le32(const uint8_t* p) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint64_t rd_le64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

// ============================================================================
// Test 1: Static Mach-O Binary Audit (Read-Only against Real Stellaris.app)
// ============================================================================

void test_static_macho_signatures() {
    std::printf("\n[TEST 1] Static arm64 Mach-O RVA, 12-byte signature, LC_FUNCTION_STARTS & overlap audit\n");

    const MacSchedHookVerifyEntry* entries = nullptr;
    const size_t count = get_mac_scheduler_verify_table(&entries);
    CHECK(entries != nullptr && count == 17u, "verify table exposes all 17 scheduler hook entries");

    // 1A. Internal table sanity (alignment + zero RVA or 4-byte stolen-range overlap)
    bool all_aligned = true;
    bool zero_overlap = true;
    for (size_t i = 0; i < count; ++i) {
        if ((entries[i].rva & 3ULL) != 0ULL || entries[i].sig_len != 12u) {
            all_aligned = false;
        }
        for (size_t j = i + 1u; j < count; ++j) {
            const uintptr_t a0 = entries[i].rva;
            const uintptr_t a1 = a0 + 4ULL; // A64 B imm26 steals 1 single 4-byte instruction
            const uintptr_t b0 = entries[j].rva;
            const uintptr_t b1 = b0 + 4ULL;
            if (a0 < b1 && b0 < a1) {
                zero_overlap = false;
                std::printf("  [OVERLAP] %s (0x%llx) vs %s (0x%llx)\n",
                            entries[i].name,
                            static_cast<unsigned long long>(a0),
                            entries[j].name,
                            static_cast<unsigned long long>(b0));
            }
        }
    }
    CHECK(all_aligned, "all 17 RVAs are 4-byte aligned with 12-byte signatures");
    CHECK(zero_overlap, "zero RVA or 4-byte stolen-instruction overlaps across all 17 entries");

    // 1B. Locate real Stellaris Mach-O binary read-only (NEVER execute!)
    std::string bin_path;
    if (const char* env_bin = std::getenv("MTS_STELLARIS_BIN"); env_bin && *env_bin) {
        bin_path = env_bin;
    } else if (const char* home = std::getenv("HOME"); home && *home) {
        bin_path = std::string(home) +
                   "/Library/Application Support/Steam/steamapps/common/Stellaris/stellaris.app/Contents/MacOS/stellaris";
    }

    int fd = bin_path.empty() ? -1 : ::open(bin_path.c_str(), O_RDONLY);
    if (fd < 0) {
        std::printf("  [INFO] Real Stellaris binary not present at '%s'; skipping live file byte compare\n",
                    bin_path.c_str());
        return;
    }

    uint8_t hdr_buf[4096]{};
    const ssize_t n_hdr = ::pread(fd, hdr_buf, sizeof(hdr_buf), 0);
    CHECK(n_hdr >= 64, "read Mach-O header");

    uint64_t slice_off  = 0;
    uint32_t magic      = rd_le32(hdr_buf);
    if (magic == 0xBEBAFECAUL || magic == 0xCAFEBABEUL) {
        const bool swapped = (magic == 0xBEBAFECAUL);
        const uint32_t nfat = swapped ? bswap32_u(rd_le32(hdr_buf + 4)) : rd_le32(hdr_buf + 4);
        for (uint32_t i = 0; i < nfat && (8u + (i + 1u) * 20u) <= static_cast<size_t>(n_hdr); ++i) {
            const uint8_t* fa = hdr_buf + 8u + i * 20u;
            const uint32_t cputype = swapped ? bswap32_u(rd_le32(fa)) : rd_le32(fa);
            const uint32_t off32   = swapped ? bswap32_u(rd_le32(fa + 8)) : rd_le32(fa + 8);
            if (cputype == 0x0100000Cu) { // CPU_TYPE_ARM64
                slice_off = off32;
                break;
            }
        }
        CHECK(slice_off > 0ULL, "found CPU_TYPE_ARM64 slice inside Universal Fat Mach-O");
    }

    std::vector<uint8_t> mh(32768u, 0u);
    const ssize_t n_mh = ::pread(fd, mh.data(), mh.size(), static_cast<off_t>(slice_off));
    CHECK(n_mh >= 4096, "read arm64 Mach-O load commands");
    CHECK(rd_le32(mh.data()) == 0xFEEDFACFu && rd_le32(mh.data() + 4) == 0x0100000Cu,
          "arm64 slice has MH_MAGIC_64 (0xfeedfacf) and CPU_TYPE_ARM64");

    const uint32_t ncmds = rd_le32(mh.data() + 16);
    bool     uuid_ok     = false;
    uint64_t text_start  = 0;
    uint64_t text_end    = 0;
    uint32_t fn_off      = 0;
    uint32_t fn_size     = 0;

    size_t cmd_off = 32u;
    for (uint32_t c = 0; c < ncmds && (cmd_off + 8u) <= mh.size(); ++c) {
        const uint32_t cmd     = rd_le32(mh.data() + cmd_off);
        const uint32_t cmdsize = rd_le32(mh.data() + cmd_off + 4u);
        if (cmdsize < 8u || (cmd_off + cmdsize) > mh.size()) break;

        if (cmd == 0x1Bu && cmdsize >= 24u) { // LC_UUID
            uuid_ok = (std::memcmp(mh.data() + cmd_off + 8u, kStellarisV462Arm64Uuid, 16u) == 0);
        } else if (cmd == 0x19u && cmdsize >= 72u) { // LC_SEGMENT_64
            const uint32_t nsects = rd_le32(mh.data() + cmd_off + 64u);
            size_t soff = cmd_off + 72u;
            for (uint32_t s = 0; s < nsects && (soff + 80u) <= (cmd_off + cmdsize); ++s) {
                if (std::strncmp(reinterpret_cast<const char*>(mh.data() + soff), "__text", 16) == 0 &&
                    std::strncmp(reinterpret_cast<const char*>(mh.data() + soff + 16u), "__TEXT", 16) == 0)
                {
                    const uint64_t s_size = rd_le64(mh.data() + soff + 40u);
                    const uint32_t s_off  = rd_le32(mh.data() + soff + 48u);
                    text_start = s_off;
                    text_end   = s_off + s_size;
                }
                soff += 80u;
            }
        } else if (cmd == 0x26u && cmdsize >= 16u) { // LC_FUNCTION_STARTS
            fn_off  = rd_le32(mh.data() + cmd_off + 8u);
            fn_size = rd_le32(mh.data() + cmd_off + 12u);
        }
        cmd_off += cmdsize;
    }

    CHECK(uuid_ok, "LC_UUID matches kStellarisV462Arm64Uuid (7187791D-5227-3B7C-A4D1-E39760ED1DA2)");
    CHECK(text_start == 0x00008490ULL && text_end == 0x02bda32cULL, "__TEXT,__text bounds match v4.6.2 arm64");
    CHECK(fn_off > 0u && fn_size > 0u, "located LC_FUNCTION_STARTS table");

    std::vector<uintptr_t> fn_starts;
    if (fn_size > 0u) {
        std::vector<uint8_t> fnbuf(fn_size, 0u);
        if (::pread(fd, fnbuf.data(), fn_size, static_cast<off_t>(slice_off + fn_off)) == static_cast<ssize_t>(fn_size)) {
            uintptr_t cur = 0;
            size_t p = 0;
            while (p < fn_size) {
                uint64_t val = 0;
                uint32_t sh  = 0;
                while (p < fn_size) {
                    const uint8_t b = fnbuf[p++];
                    val |= static_cast<uint64_t>(b & 0x7Fu) << sh;
                    sh += 7u;
                    if ((b & 0x80u) == 0u) break;
                }
                if (val == 0ULL) break;
                cur += static_cast<uintptr_t>(val);
                fn_starts.push_back(cur);
            }
        }
    }
    std::sort(fn_starts.begin(), fn_starts.end());
    CHECK(fn_starts.size() > 200000u, "decoded 211k+ LC_FUNCTION_STARTS function entry points");

    for (size_t i = 0; i < count; ++i) {
        const auto& e = entries[i];
        const bool in_text = (e.rva >= text_start && (e.rva + 12ULL) <= text_end);
        const bool is_fn   = std::binary_search(fn_starts.begin(), fn_starts.end(), e.rva);

        uint8_t actual[12]{};
        const ssize_t nr = ::pread(fd, actual, 12u, static_cast<off_t>(slice_off + e.rva));
        const bool sig_ok = (nr == 12) && (std::memcmp(actual, e.expected_sig, 12u) == 0);

        // First A64 4-byte stolen instruction safety check (reject RET/BR/BLR/PACIASP/PACIBSP)
        const uint32_t insn0 = rd_le32(actual);
        const bool bad_first =
            ((insn0 & 0xFFFFFC1Fu) == 0xD65F0000u) || // RET
            ((insn0 & 0xFFFFFC1Fu) == 0xD61F0000u) || // BR
            ((insn0 & 0xFFFFFC1Fu) == 0xD63F0000u) || // BLR
            (insn0 == 0xD503233Fu) ||                 // PACIASP
            (insn0 == 0xD503237Fu) ||                 // PACIBSP
            (insn0 == 0xD65F0FFFu) ||                 // RETAA
            (insn0 == 0xD65F1FFFu);                   // RETAB

        CHECK(in_text && is_fn && sig_ok && !bad_first, e.name);
    }

    ::close(fd);
}

// ============================================================================
// Test 2: alignas(128) MacLockFreeTaskSlab 10-Thread Stress & 2P->8C Transfers
// ============================================================================

void test_taskslab_stress() {
    std::printf("\n[TEST 2] MacLockFreeTaskSlab alignas(128) 10-thread stress + 2P->8C ABA recycling\n");

    static_assert(alignof(MacLockFreeTaskSlab) == kAppleCacheLine, "MacLockFreeTaskSlab 128B aligned");

    MacLockFreeTaskSlab slab;
    CHECK(slab.init(), "MacLockFreeTaskSlab::init()");

    CHECK(slab.try_alloc(0, 64) == nullptr, "size==0 returns nullptr");
    CHECK(slab.try_alloc(257, 64) == nullptr, "size>256 returns nullptr");
    CHECK(slab.try_alloc(64, 128) == nullptr, "align>slot_size returns nullptr");
    void* p128 = slab.try_alloc(128, 128);
    CHECK(p128 != nullptr && (reinterpret_cast<uintptr_t>(p128) & 127ULL) == 0ULL,
          "128B class returns 128B-aligned Apple cacheline pointer");
    CHECK(slab.try_free(p128), "try_free(128B slot)");

    void* foreign = std::malloc(128);
    CHECK(!slab.owns_ptr(foreign), "foreign heap pointer not owned");
    CHECK(!slab.try_free(foreign), "try_free(foreign) returns false");
    std::free(foreign);

    // 2A. 10 threads (8P + 2E) x 100,000 ops = 1,000,000 concurrent alloc/verify/free pairs
    constexpr int kThreads = 10;
    constexpr int kOpsPerThread = 100000;
    std::atomic<uint64_t> bad_align{0};
    std::atomic<uint64_t> bad_magic{0};
    std::atomic<uint64_t> null_alloc{0};

    const uint64_t t0 = mac_read_cntvct();
    {
        std::vector<std::thread> workers;
        workers.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            workers.emplace_back([&, t]() {
                constexpr int kBatch = 32;
                void*    ptrs[kBatch];
                uint64_t tags[kBatch];
                for (int round = 0; round < kOpsPerThread / kBatch; ++round) {
                    for (int i = 0; i < kBatch; ++i) {
                        const size_t   sz = (i % 3 == 0) ? 64u : ((i % 3 == 1) ? 128u : 256u);
                        const uint32_t al = static_cast<uint32_t>(sz);
                        void* p = slab.try_alloc(sz, al);
                        if (!p) {
                            null_alloc.fetch_add(1, std::memory_order_relaxed);
                            ptrs[i] = nullptr;
                            continue;
                        }
                        if ((reinterpret_cast<uintptr_t>(p) & (sz - 1u)) != 0u) {
                            bad_align.fetch_add(1, std::memory_order_relaxed);
                        }
                        const uint64_t tag = (static_cast<uint64_t>(t + 1) << 48) ^
                                             (static_cast<uint64_t>(round) << 16) ^
                                             static_cast<uint64_t>(i);
                        auto* u = static_cast<uint64_t*>(p);
                        u[0] = tag;
                        u[(sz / 8u) - 1u] = ~tag;
                        ptrs[i] = p;
                        tags[i] = tag;
                    }
                    for (int i = kBatch - 1; i >= 0; --i) {
                        if (!ptrs[i]) continue;
                        const size_t sz = (i % 3 == 0) ? 64u : ((i % 3 == 1) ? 128u : 256u);
                        auto* u = static_cast<uint64_t*>(ptrs[i]);
                        if (u[0] != tags[i] || u[(sz / 8u) - 1u] != ~tags[i]) {
                            bad_magic.fetch_add(1, std::memory_order_relaxed);
                        }
                        if (!slab.try_free(ptrs[i])) {
                            bad_magic.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                }
            });
        }
        for (auto& w : workers) w.join();
    }
    const double ms_local = static_cast<double>(mac_cnt_to_us(mac_read_cntvct() - t0, mac_read_cntfrq())) / 1000.0;
    std::printf("  10T x 100k = 1.0M alloc+free pairs: %.2f ms\n", ms_local);

    CHECK(null_alloc.load() == 0, "10T stress: zero null allocs");
    CHECK(bad_align.load() == 0,  "10T stress: 100% 64B/128B/256B alignment");
    CHECK(bad_magic.load() == 0,  "10T stress: zero memory corruption");

    // 2B. Cross-thread 2 Producers -> 8 Consumers (400,000 cross-thread frees exercising 40-bit ABA stack)
    constexpr int      kProducers    = 2;
    constexpr int      kConsumers    = 8;
    constexpr int      kItemsPerProd = 200000;
    constexpr uint32_t kRingCap      = 8192u;
    struct Item {
        void*    ptr;
        uint64_t tag;
        uint32_t sz;
    };
    struct alignas(kAppleCacheLine) SpscRing {
        alignas(kAppleCacheLine) std::atomic<uint32_t> write{0};
        alignas(kAppleCacheLine) std::atomic<uint32_t> read{0};
        Item buf[kRingCap];
    };
    auto* rings = new SpscRing[kConsumers];
    std::atomic<int>      prod_done{0};
    std::atomic<uint64_t> x_consumed{0};
    std::atomic<uint64_t> x_corrupt{0};

    std::vector<std::thread> prod_threads;
    std::vector<std::thread> cons_threads;

    for (int c = 0; c < kConsumers; ++c) {
        cons_threads.emplace_back([&, c]() {
            SpscRing& r = rings[c];
            for (;;) {
                const uint32_t rd = r.read.load(std::memory_order_relaxed);
                uint32_t wr = r.write.load(std::memory_order_acquire);
                if (rd == wr) {
                    if (prod_done.load(std::memory_order_acquire) == kProducers) {
                        wr = r.write.load(std::memory_order_acquire);
                        if (rd == wr) break;
                    }
                    asm volatile("isb" ::: "memory");
                    continue;
                }
                const Item it = r.buf[rd & (kRingCap - 1u)];
                r.read.store(rd + 1u, std::memory_order_release);

                auto* u = static_cast<uint64_t*>(it.ptr);
                if (u[0] != it.tag || u[(it.sz / 8u) - 1u] != ~it.tag || !slab.try_free(it.ptr)) {
                    x_corrupt.fetch_add(1, std::memory_order_relaxed);
                }
                x_consumed.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }

    for (int p = 0; p < kProducers; ++p) {
        prod_threads.emplace_back([&, p]() {
            const int c_base = p * (kConsumers / kProducers);
            const int c_cnt  = kConsumers / kProducers;
            for (int i = 0; i < kItemsPerProd; ++i) {
                const uint32_t sz = (i & 1) ? 128u : 64u;
                void* ptr = slab.try_alloc(sz, 64u);
                if (!ptr || (reinterpret_cast<uintptr_t>(ptr) & 63ULL) != 0ULL) {
                    x_corrupt.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                const uint64_t tag = (static_cast<uint64_t>(p + 1) << 40) | static_cast<uint64_t>(i);
                auto* u = static_cast<uint64_t*>(ptr);
                u[0] = tag;
                u[(sz / 8u) - 1u] = ~tag;

                SpscRing& r = rings[c_base + (i % c_cnt)];
                for (;;) {
                    const uint32_t wr = r.write.load(std::memory_order_relaxed);
                    const uint32_t rd = r.read.load(std::memory_order_acquire);
                    if (wr - rd < kRingCap) {
                        r.buf[wr & (kRingCap - 1u)] = Item{ptr, tag, sz};
                        r.write.store(wr + 1u, std::memory_order_release);
                        break;
                    }
                    asm volatile("isb" ::: "memory");
                }
            }
            prod_done.fetch_add(1, std::memory_order_release);
        });
    }

    for (auto& pt : prod_threads) pt.join();
    for (auto& ct : cons_threads) ct.join();
    delete[] rings;

    const MacLockFreeTaskSlab::Stats st = slab.get_stats();
    std::printf("  2P->8C 400k transfers: allocs=%llu frees=%llu batch_pops=%llu batch_pushes=%llu committed=%llu KiB\n",
                static_cast<unsigned long long>(st.fast_allocs),
                static_cast<unsigned long long>(st.fast_frees),
                static_cast<unsigned long long>(st.batch_pops),
                static_cast<unsigned long long>(st.batch_pushes),
                static_cast<unsigned long long>(st.committed_bytes / 1024ULL));

    CHECK(x_consumed.load() == static_cast<uint64_t>(kProducers * kItemsPerProd), "all 400k items transferred");
    CHECK(x_corrupt.load() == 0, "zero cross-thread corruption");
    CHECK(st.batch_pushes > 0 && st.batch_pops > 0, "global 40-bit ABA LSE stack recycled batches");
    CHECK(st.committed_bytes <= 16ULL * 1024ULL * 1024ULL, "committed memory bounded <= 16 MiB");

    slab.shutdown();
}

// ============================================================================
// Mock Detour Harness for Live Integration Testing of hk_* Detours
// ============================================================================

struct MockHookEntry {
    std::string name;
    uintptr_t   rva;
    void*       detour_fn;
};

struct MockHarness {
    static constexpr uintptr_t kFakeExeBase = 0x200000000ULL; // non-mapped synthetic base
    std::vector<MockHookEntry> hooks;

    static MockHarness* instance;

    void* find_detour(const char* name) const {
        for (const auto& h : hooks) {
            if (h.name == name) return h.detour_fn;
        }
        return nullptr;
    }

    static uint32_t orig_worker_ring_drain(void*) { return 1u; }
    static void     orig_spin_wait_task(void*) {}
    static uint32_t orig_should_render_qpc(void*, double) { return 1u; }
    static void*    orig_taskslab_alloc(void*, size_t sz, uint32_t) { return std::malloc(sz); }
    static void     orig_taskslab_free(void*, void* p) { std::free(p); }
    static void     orig_wake_workers_cnt(void*, int32_t) {}
    static void     orig_wake_workers(void*, int32_t) {}

    static int32_t  last_spawn_arg;
    static uint32_t last_spawn_cpu_cnt;
    static uint32_t orig_get_cpu_count() { return 10u; } // M1 Pro vanilla logical/physical total

    static uint32_t orig_pdx_task_spawn(int32_t threads_arg) {
        last_spawn_arg = threads_arg;
        auto* hk_cpu = reinterpret_cast<uint32_t (*)()>(instance->find_detour("MacSched_GetCpuCount"));
        const uint32_t cpu = hk_cpu ? hk_cpu() : orig_get_cpu_count();
        last_spawn_cpu_cnt = cpu;
        return 1u;
    }

    static void  orig_waitgroup_append(void*, void*) {}
    static void  orig_waitgroup_move(void*, void*) {}

    static qos_class_t last_trampoline_qos;
    static std::function<void(void*)> custom_trampoline_body;
    static void* orig_worker_trampoline(void* w) {
        qos_class_t q = QOS_CLASS_UNSPECIFIED;
        int rel = 0;
        ::pthread_get_qos_class_np(::pthread_self(), &q, &rel);
        last_trampoline_qos = q;
        if (custom_trampoline_body) {
            custom_trampoline_body(w);
        }
        return nullptr;
    }

    static int32_t orig_add_workers(void* pool_ptr, int32_t count, int32_t prio) {
        if (pool_ptr && count > 0) {
            auto* p = static_cast<uint8_t*>(pool_ptr);
            const size_t off = (prio == 0) ? mac_sched_off::kPoolBelowNormalCountOff
                                           : mac_sched_off::kPoolNormalCountOff;
            reinterpret_cast<std::atomic<int32_t>*>(p + off)->fetch_add(count, std::memory_order_acq_rel);
        }
        return count;
    }

    static void     orig_execute_task(void*, void*) {}
    static uint32_t orig_worker_pop_wait(void*, void**) { return 0u; }
    static void     orig_submit_single(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t) {}
    static void     orig_submit_batch(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t) {}

    static bool install_detour_cb(
        const char* name,
        uintptr_t target_addr,
        const uint8_t expected_sig[12],
        void* detour_fn,
        void** out_orig)
    {
        (void)expected_sig;
        const uintptr_t rva = target_addr - kFakeExeBase;
        instance->hooks.push_back(MockHookEntry{name, rva, detour_fn});

        if (std::strcmp(name, "MacSched_WorkerRingDrain") == 0)        *out_orig = reinterpret_cast<void*>(&orig_worker_ring_drain);
        else if (std::strcmp(name, "MacSched_SpinWaitTask") == 0)      *out_orig = reinterpret_cast<void*>(&orig_spin_wait_task);
        else if (std::strcmp(name, "MacSched_ShouldRenderMidTickQpc") == 0) *out_orig = reinterpret_cast<void*>(&orig_should_render_qpc);
        else if (std::strcmp(name, "MacSched_TaskSlabAlloc") == 0)     *out_orig = reinterpret_cast<void*>(&orig_taskslab_alloc);
        else if (std::strcmp(name, "MacSched_TaskSlabFree") == 0)      *out_orig = reinterpret_cast<void*>(&orig_taskslab_free);
        else if (std::strcmp(name, "MacSched_WakeWorkersCount") == 0)  *out_orig = reinterpret_cast<void*>(&orig_wake_workers_cnt);
        else if (std::strcmp(name, "MacSched_WakeWorkers") == 0)       *out_orig = reinterpret_cast<void*>(&orig_wake_workers);
        else if (std::strcmp(name, "MacSched_PdxTaskSpawn") == 0)      *out_orig = reinterpret_cast<void*>(&orig_pdx_task_spawn);
        else if (std::strcmp(name, "MacSched_WaitGroupAppend") == 0)   *out_orig = reinterpret_cast<void*>(&orig_waitgroup_append);
        else if (std::strcmp(name, "MacSched_WaitGroupMove") == 0)     *out_orig = reinterpret_cast<void*>(&orig_waitgroup_move);
        else if (std::strcmp(name, "MacSched_WorkerTrampoline") == 0)  *out_orig = reinterpret_cast<void*>(&orig_worker_trampoline);
        else if (std::strcmp(name, "MacSched_AddWorkers") == 0)        *out_orig = reinterpret_cast<void*>(&orig_add_workers);
        else if (std::strcmp(name, "MacSched_ExecuteTask") == 0)       *out_orig = reinterpret_cast<void*>(&orig_execute_task);
        else if (std::strcmp(name, "MacSched_WorkerPopOrWait") == 0)   *out_orig = reinterpret_cast<void*>(&orig_worker_pop_wait);
        else if (std::strcmp(name, "MacSched_SubmitSingleTask") == 0)  *out_orig = reinterpret_cast<void*>(&orig_submit_single);
        else if (std::strcmp(name, "MacSched_SubmitBatchTask") == 0)   *out_orig = reinterpret_cast<void*>(&orig_submit_batch);
        else if (std::strcmp(name, "MacSched_GetCpuCount") == 0)       *out_orig = reinterpret_cast<void*>(&orig_get_cpu_count);
        else return false;
        return true;
    }
};

MockHarness*               MockHarness::instance              = nullptr;
int32_t                    MockHarness::last_spawn_arg        = -99;
uint32_t                   MockHarness::last_spawn_cpu_cnt    = 0;
qos_class_t                MockHarness::last_trampoline_qos   = QOS_CLASS_UNSPECIFIED;
std::function<void(void*)> MockHarness::custom_trampoline_body{};

// ============================================================================
// Test 3: AMP P-Core / E-Core Topology Policy & Live Darwin XNU QoS Routing
// ============================================================================

void test_amp_topology_and_qos() {
    std::printf("\n[TEST 3] AMP P-core / E-core topology planner & live Darwin XNU QoS verification\n");

    // 3A. Policy matrix across Apple Silicon generations
    {
        const auto air = compute_mac_amp_plan(MacCpuTopology{8, 4, 4, 16ULL << 20, 24000000ULL}, 0, 0);
        CHECK(air.target_normal_total == 4 && air.target_normal_workers == 3 && air.bn_worker_cap == 4,
              "M1/M2/M3 Air (4P+4E): 1 Main + 3 Task_N = 4 P-cores, bn_cap = 4 E-cores");

        const auto pro = compute_mac_amp_plan(MacCpuTopology{10, 8, 2, 12ULL << 20, 24000000ULL}, 0, 0);
        CHECK(pro.target_normal_total == 8 && pro.target_normal_workers == 7 && pro.bn_worker_cap == 2,
              "M1 Pro (8P+2E): 1 Main + 7 Task_N = 8 P-cores, bn_cap = 2 E-cores");

        const auto max_soc = compute_mac_amp_plan(MacCpuTopology{16, 12, 4, 32ULL << 20, 24000000ULL}, 0, 0);
        CHECK(max_soc.target_normal_total == 12 && max_soc.target_normal_workers == 11 && max_soc.bn_worker_cap == 4,
              "M3/M4 Max (12P+4E): 1 Main + 11 Task_N = 12 P-cores, bn_cap = 4 E-cores");

        const auto ultra = compute_mac_amp_plan(MacCpuTopology{24, 16, 8, 64ULL << 20, 24000000ULL}, 0, 0);
        CHECK(ultra.target_normal_total == 16 && ultra.target_normal_workers == 15 && ultra.bn_worker_cap == 8,
              "M1/M2 Ultra (16P+8E): 1 Main + 15 Task_N = 16 P-cores, bn_cap = 8 E-cores");

        const auto forced = compute_mac_amp_plan(MacCpuTopology{10, 8, 2, 12ULL << 20, 24000000ULL}, 6, 3);
        CHECK(forced.p_threads_forced_env && forced.target_normal_total == 6 &&
              forced.target_normal_workers == 5 && forced.bn_worker_cap == 3,
              "Explicit MTS_P_THREADS=6 & MTS_BN_CAP=3 override");
    }

    // 3B. Live Darwin QoS + PdxTaskSpawn / AddWorkers detour verification
    ::setenv("MTS_OPT_SCHEDULER", "1", 1);
    ::unsetenv("MTS_P_THREADS");
    ::unsetenv("MTS_BN_CAP");

    MockHarness harness;
    MockHarness::instance = &harness;
    MockHarness::custom_trampoline_body = nullptr;

    MacContext ctx{};
    ctx.exe_base       = MockHarness::kFakeExeBase;
    ctx.topo           = MacCpuTopology{10, 8, 2, 12ULL << 20, mac_read_cntfrq()};
    ctx.install_detour = &MockHarness::install_detour_cb;

    const MacModuleStatus st = init_opt_mac_scheduler(ctx);
    CHECK(st.enabled && st.installed && st.hooks_ok == 17u && st.hooks_failed == 0u,
          "init_opt_mac_scheduler installed all 17 detours");

    auto* fn_spawn = reinterpret_cast<uint32_t (*)(int32_t)>(harness.find_detour("MacSched_PdxTaskSpawn"));
    auto* fn_add   = reinterpret_cast<int32_t (*)(void*, int32_t, int32_t)>(harness.find_detour("MacSched_AddWorkers"));
    auto* fn_tramp = reinterpret_cast<void* (*)(void*)>(harness.find_detour("MacSched_WorkerTrampoline"));

    // Default unforced spawn (-1): GetCpuCount returns 8 (P-cores), AddWorkers caps Task_N to 7 and Task_BN to 2!
    fn_spawn(-1);
    CHECK(MockHarness::last_spawn_arg == -1 && MockHarness::last_spawn_cpu_cnt == 8u,
          "unforced PdxTaskSpawn(-1) sees GetCpuCount() == 8 (M1 Pro P-cores instead of 10)");

    alignas(64) uint8_t fake_pool[0xa00]{};
    // Simulate CPdxTaskPool base constructor pre-spawning 2 Task_N and 2 Task_BN
    *reinterpret_cast<int32_t*>(fake_pool + mac_sched_off::kPoolNormalCountOff)      = 2;
    *reinterpret_cast<int32_t*>(fake_pool + mac_sched_off::kPoolBelowNormalCountOff) = 2;

    const int32_t added_norm = fn_add(fake_pool, 7, 1); // tries to add 7 more (would be 9 total)
    const int32_t added_bn   = fn_add(fake_pool, 7, 0); // tries to add 7 more (would be 9 total)
    CHECK(added_norm == 5 && *reinterpret_cast<int32_t*>(fake_pool + mac_sched_off::kPoolNormalCountOff) == 7,
          "AddWorkers(prio=1) caps Task_N workers to 7 (1 Main + 7 Task_N = 8 P-cores)");
    CHECK(added_bn == 0 && *reinterpret_cast<int32_t*>(fake_pool + mac_sched_off::kPoolBelowNormalCountOff) == 2,
          "AddWorkers(prio=0) caps Task_BN workers to 2 (matching 2 Icestorm E-cores)");

    // Manual CLI `-threads=10` (`threads_arg == 10`) respected when MTS_P_THREADS is unset
    fn_spawn(10);
    CHECK(MockHarness::last_spawn_cpu_cnt == 10u,
          "manual CLI -threads=10 respected without clamping to 8");

    // Verify real XNU kernel QoS on worker threads via pthread_get_qos_class_np
    qos_class_t bn_qos   = QOS_CLASS_UNSPECIFIED;
    qos_class_t norm_qos = QOS_CLASS_UNSPECIFIED;

    std::thread t_bn([&]() {
        alignas(64) uint8_t w[0x200]{};
        *reinterpret_cast<uint8_t**>(w + mac_sched_off::kWorkerPoolPtrOff) = fake_pool;
        *reinterpret_cast<int32_t*>(w + mac_sched_off::kWorkerIdxOff)      = 0;
        *reinterpret_cast<int32_t*>(w + mac_sched_off::kWorkerPrioOff)     = 0; // Task_BN
        fn_tramp(w);
        bn_qos = MockHarness::last_trampoline_qos;
    });
    t_bn.join();

    std::thread t_norm([&]() {
        alignas(64) uint8_t w[0x200]{};
        *reinterpret_cast<uint8_t**>(w + mac_sched_off::kWorkerPoolPtrOff) = fake_pool;
        *reinterpret_cast<int32_t*>(w + mac_sched_off::kWorkerIdxOff)      = 0;
        *reinterpret_cast<int32_t*>(w + mac_sched_off::kWorkerPrioOff)     = 1; // Task_N
        fn_tramp(w);
        norm_qos = MockHarness::last_trampoline_qos;
    });
    t_norm.join();

    CHECK(bn_qos == QOS_CLASS_UTILITY,
          "Task_BN (prio=0) runs at QOS_CLASS_UTILITY (0x11 -> E-core offloaded)");
    CHECK(norm_qos == QOS_CLASS_USER_INITIATED && static_cast<uint32_t>(norm_qos) != 0x21u,
          "Task_N (prio=1) runs at QOS_CLASS_USER_INITIATED (0x19) and NEVER 0x21");

    shutdown_opt_mac_scheduler();
}

// ============================================================================
// Test 4: Calibrated ARM64 ISB Spin-Wait
// ============================================================================

void test_apple_isb_spin_wait() {
    std::printf("\n[TEST 4] Calibrated ARM64 ISB apple_spin_wait_state (0 swtch_pri on short tasks)\n");

    std::atomic<uint8_t> done2{2u};
    std::atomic<uint8_t> done3{3u};
    CHECK(apple_spin_wait_state(&done2) == 0ULL, "immediate exit on state == 2");
    CHECK(apple_spin_wait_state(&done3) == 0ULL, "immediate exit on state == 3");
    CHECK(apple_spin_wait_state(nullptr) == 0ULL, "nullptr safe");

    // 4A. Short ~10 us active peer task (synchronized start, no kernel sleep jitter) ->
    //     completes inside ISB window with ZERO sched_yield() traps!
    std::atomic<uint8_t> short_state{1u};
    std::atomic<bool>    short_ready{false};
    std::atomic<bool>    short_go{false};
    std::thread signaller([&]() {
        short_ready.store(true, std::memory_order_release);
        while (!short_go.load(std::memory_order_acquire)) {
            asm volatile("yield" ::: "memory");
        }
        const auto t0 = std::chrono::steady_clock::now();
        while (std::chrono::steady_clock::now() - t0 < std::chrono::microseconds(10)) {
            asm volatile("isb" ::: "memory");
        }
        short_state.store(2u, std::memory_order_release);
    });
    while (!short_ready.load(std::memory_order_acquire)) {
        asm volatile("yield" ::: "memory");
    }
    short_go.store(true, std::memory_order_release);
    const uint64_t short_yields = apple_spin_wait_state(&short_state, 64u, 2048u);
    signaller.join();
    CHECK(short_yields == 0ULL, "short active peer task completes inside ISB backoff with 0 sched_yield() syscalls");

    // 4B. Longer ~1.5 ms straggler task -> throttled sched_yield() fallback wakes cleanly
    std::atomic<uint8_t> long_state{1u};
    const auto long_t0 = std::chrono::steady_clock::now();
    std::thread long_sig([&]() {
        std::this_thread::sleep_for(std::chrono::microseconds(1500));
        long_state.store(2u, std::memory_order_release);
    });
    const uint64_t long_yields = apple_spin_wait_state(&long_state, 10u, 128u);
    long_sig.join();
    const uint64_t elapsed_us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - long_t0).count());
    const uint64_t max_expected_yields = std::max<uint64_t>(8000ULL, elapsed_us * 12ULL);
    std::printf("  straggler elapsed=%llu us, throttled yields=%llu (max=%llu)\n",
                static_cast<unsigned long long>(elapsed_us),
                static_cast<unsigned long long>(long_yields),
                static_cast<unsigned long long>(max_expected_yields));
    CHECK(long_yields > 0ULL && long_yields <= max_expected_yields,
          "straggler wakes cleanly with bounded ISB-throttled sched_yield count");
}

// ============================================================================
// Test 5: Smart SubQueue Wakeup Engine (0x78 WaitSlot & Fallthrough Bug Fix)
// ============================================================================

void test_smart_wakeup_engine() {
    std::printf("\n[TEST 5] mac_wake_subqueue_smart_impl (0x78 WaitSlot & WakeWorkersCount storm fix)\n");

    static uint64_t s_locks   = 0;
    static uint64_t s_unlocks = 0;
    static uint64_t s_signals = 0;

    MacWakeSyncCallbacks cb{};
    cb.mtx_lock   = [](void*) { ++s_locks; };
    cb.mtx_unlock = [](void*) { ++s_unlocks; };
    cb.cnd_signal = [](void*) { ++s_signals; };

    constexpr int32_t kWorkers = 8;
    alignas(128) uint8_t subqueue[0x300]{};
    alignas(128) uint8_t slots[kWorkers * mac_sched_off::kWaitSlotStride]{};
    alignas(128) uint8_t container[0x200]{};
    alignas(128) uint8_t workers[kWorkers][0x80]{};

    *reinterpret_cast<uint8_t**>(subqueue + mac_sched_off::kSubQueueSlotsPtrOff)        = slots;
    *reinterpret_cast<int32_t*>(subqueue + mac_sched_off::kSubQueueSlotCountOff)        = kWorkers;
    *reinterpret_cast<uint8_t**>(subqueue + mac_sched_off::kSubQueueContainerPtrOff)    = container;
    for (int32_t i = 0; i < kWorkers; ++i) {
        *reinterpret_cast<uint8_t**>(subqueue + mac_sched_off::kSubQueueWorkersOff + static_cast<size_t>(i) * 8u) = workers[i];
    }

    auto set_slot_state = [&](int32_t idx, uint8_t st, uint8_t busy = 0u) {
        slots[static_cast<size_t>(idx) * mac_sched_off::kWaitSlotStride + mac_sched_off::kWaitSlotStateOff] = st;
        workers[idx][mac_sched_off::kWorkerBusyFlagOff] = busy;
    };

    // 5A. All 8 slots already armed (state == 2) + count_hint = 100 -> ZERO mutex locks (fixes 800-lock storm!)
    for (int32_t i = 0; i < kWorkers; ++i) set_slot_state(i, 2u);
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerWriteIdxOff) = 200u;
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerReadIdxOff)  = 0u;
    s_locks = s_unlocks = s_signals = 0;
    MacWakeSmartStats st{};
    mac_wake_subqueue_smart_impl(subqueue, 0, 100, false, false, -1, cb, &st);
    CHECK(s_locks == 0 && s_signals == 0 && st.skipped_redundant == 1u,
          "all slots armed (state==2): 0 mutex locks even with count_hint=100");

    // 5B. Half-wakeup fix: 6 pending tasks with count_hint=3 wakes all 6 sleeping workers
    for (int32_t i = 0; i < kWorkers; ++i) set_slot_state(i, 1u);
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerWriteIdxOff) = 16u;
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerReadIdxOff)  = 10u; // pending = 6
    s_locks = s_unlocks = s_signals = 0;
    mac_wake_subqueue_smart_impl(subqueue, 0, 3, false, false, -1, cb, &st);
    CHECK(s_locks == 6 && s_unlocks == 6 && s_signals == 6 && st.sleeping_woken == 6u,
          "half-wakeup fix: pending=6 wakes 6 sleeping workers with notify_one");

    // 5C. Nested worker wakeup excludes self_worker_idx (worker 2) and wakes exact remaining peers
    for (int32_t i = 0; i < kWorkers; ++i) set_slot_state(i, 1u);
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerWriteIdxOff) = 100u;
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerReadIdxOff)  = 0u;
    s_locks = s_unlocks = s_signals = 0;
    mac_wake_subqueue_smart_impl(subqueue, 0, 0, true, true, /*self=*/2, cb, &st);
    CHECK(s_signals == 7 && slots[2u * mac_sched_off::kWaitSlotStride + mac_sched_off::kWaitSlotStateOff] == 1u,
          "nested wake wakes 7 sibling workers and excludes self_worker_idx=2");

    // 5D. only_if_pending == true with pending == 0 (ExecuteTask / WorkerPopOrWait) skips false wakeup
    for (int32_t i = 0; i < kWorkers; ++i) set_slot_state(i, 1u);
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerWriteIdxOff) = 42u;
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerReadIdxOff)  = 42u; // pending = 0
    s_locks = s_unlocks = s_signals = 0;
    mac_wake_subqueue_smart_impl(subqueue, 0, 0, true, false, 0, cb, &st);
    CHECK(s_locks == 0 && s_signals == 0, "only_if_pending=true skips empty-ring false wakeup");

    // 5E. Pass 3 idle-first arming: worker 0..3 busy (state 0, busy 1), worker 4 idle (state 0, busy 0)
    for (int32_t i = 0; i < 4; ++i) set_slot_state(i, 0u, /*busy=*/1u);
    set_slot_state(4, 0u, /*busy=*/0u);
    for (int32_t i = 5; i < kWorkers; ++i) set_slot_state(i, 0u, /*busy=*/1u);
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerWriteIdxOff) = 51u;
    *reinterpret_cast<uint32_t*>(container + mac_sched_off::kContainerReadIdxOff)  = 50u; // pending = 1
    s_locks = s_unlocks = s_signals = 0;
    mac_wake_subqueue_smart_impl(subqueue, 0, 1, false, false, -1, cb, &st);
    CHECK(s_locks == 1 && s_signals == 0 &&
          slots[4u * mac_sched_off::kWaitSlotStride + mac_sched_off::kWaitSlotStateOff] == 2u &&
          slots[0u * mac_sched_off::kWaitSlotStride + mac_sched_off::kWaitSlotStateOff] == 0u,
          "Pass 3 arms idle transitioning worker (idx 4) before busy workers");
}

// ============================================================================
// Test 6: End-to-End Multi-Worker hk_WorkerPopOrWait + hk_ExecuteTask Pool
// ============================================================================

struct FakeFunctor {
    void**                vtable;
    std::atomic<int32_t>* counter;
    uint32_t              sleep_us;

    static void destroy_inplace(void*) {}
    static void destroy_delete(void*) {}
    static void execute(void* self_raw) {
        auto* self = static_cast<FakeFunctor*>(self_raw);
        if (self->sleep_us > 0u) {
            std::this_thread::sleep_for(std::chrono::microseconds(self->sleep_us));
        } else {
            // Burn ~2 us so CNTVCT_EL0 microsecond timer records non-zero active_us
            const uint64_t start = mac_read_cntvct();
            while ((mac_read_cntvct() - start) < 60ULL) {
                asm volatile("isb" ::: "memory");
            }
        }
        self->counter->fetch_add(1, std::memory_order_acq_rel);
    }
};

void test_end_to_end_worker_pool() {
    std::printf("\n[TEST 6] End-to-end 4-worker hk_WorkerPopOrWait + hk_ExecuteTask + CNTVCT_EL0 pool\n");

    ::setenv("MTS_OPT_SCHEDULER", "1", 1);
    MockHarness harness;
    MockHarness::instance = &harness;

    MacContext ctx{};
    ctx.exe_base       = MockHarness::kFakeExeBase;
    ctx.topo           = MacCpuTopology{10, 8, 2, 12ULL << 20, mac_read_cntfrq()};
    ctx.install_detour = &MockHarness::install_detour_cb;
    const MacModuleStatus st = init_opt_mac_scheduler(ctx);
    CHECK(st.installed, "scheduler initialized for live pool test");

    auto* fn_tramp      = reinterpret_cast<void* (*)(void*)>(harness.find_detour("MacSched_WorkerTrampoline"));
    auto* fn_pop        = reinterpret_cast<uint32_t (*)(void*, void**)>(harness.find_detour("MacSched_WorkerPopOrWait"));
    auto* fn_exec       = reinterpret_cast<void (*)(void*, void*)>(harness.find_detour("MacSched_ExecuteTask"));
    auto* fn_wake_cnt   = reinterpret_cast<void (*)(void*, int32_t)>(harness.find_detour("MacSched_WakeWorkersCount"));
    auto* fn_wake       = reinterpret_cast<void (*)(void*, int32_t)>(harness.find_detour("MacSched_WakeWorkers"));
    auto* fn_slab_alloc = reinterpret_cast<void* (*)(void*, size_t, uint32_t)>(harness.find_detour("MacSched_TaskSlabAlloc"));
    auto* fn_spin       = reinterpret_cast<void (*)(void*)>(harness.find_detour("MacSched_SpinWaitTask"));

    MockHarness::custom_trampoline_body = [&](void* w) {
        void* task = nullptr;
        for (;;) {
            fn_exec(w, task);
            if (!fn_pop(w, &task)) {
                break;
            }
        }
    };

    constexpr int32_t kNumWorkers = 4;
    std::vector<uint8_t> pool_mem(0xa00u, 0u);
    uint8_t* pool     = pool_mem.data();
    uint8_t* subqueue = pool + mac_sched_off::kPoolSubQueueNormalOff; // prio == 1

    // Construct real std::mutex + std::condition_variable inside each 0x78-byte WaitSlot
    std::vector<uint8_t> slots_mem(static_cast<size_t>(kNumWorkers) * mac_sched_off::kWaitSlotStride, 0u);
    uint8_t* slots = slots_mem.data();
    for (int32_t i = 0; i < kNumWorkers; ++i) {
        uint8_t* s = slots + static_cast<size_t>(i) * mac_sched_off::kWaitSlotStride;
        new (s + mac_sched_off::kWaitSlotMutexOff) std::mutex();
        new (s + mac_sched_off::kWaitSlotCondOff)  std::condition_variable();
        s[mac_sched_off::kWaitSlotStateOff] = 0u;
    }

    // SharedRingContainer: 0x100 header + 524,288 * 8B ring slots (4 MiB + 256 B)
    std::vector<uint8_t> container_mem(0x100u + 524288u * sizeof(void*), 0u);
    uint8_t* container = container_mem.data();

    *reinterpret_cast<uint8_t**>(subqueue + mac_sched_off::kSubQueueSlotsPtrOff)     = slots;
    *reinterpret_cast<int32_t*>(subqueue + mac_sched_off::kSubQueueSlotCountOff)     = kNumWorkers;
    *reinterpret_cast<int32_t*>(subqueue + mac_sched_off::kSubQueueWorkerCountOff)   = kNumWorkers;
    *reinterpret_cast<uint8_t**>(subqueue + mac_sched_off::kSubQueueContainerPtrOff) = container;

    // Allocate 4 CPdxTaskWorker structs (each 0x8180 bytes including private ring)
    std::vector<std::vector<uint8_t>> worker_mems(kNumWorkers, std::vector<uint8_t>(0x8180u, 0u));
    for (int32_t i = 0; i < kNumWorkers; ++i) {
        uint8_t* w = worker_mems[i].data();
        *reinterpret_cast<uint8_t**>(w + mac_sched_off::kWorkerPoolPtrOff)      = pool;
        *reinterpret_cast<uint8_t*>(w + mac_sched_off::kWorkerShutdownStateOff) = 1u; // active
        *reinterpret_cast<int32_t*>(w + mac_sched_off::kWorkerIdxOff)           = i;
        *reinterpret_cast<int32_t*>(w + mac_sched_off::kWorkerPrioOff)          = 1;  // Task_N
        *reinterpret_cast<uint8_t**>(subqueue + mac_sched_off::kSubQueueWorkersOff + static_cast<size_t>(i) * 8u) = w;
    }

    std::vector<std::thread> threads;
    for (int32_t i = 0; i < kNumWorkers; ++i) {
        threads.emplace_back([&, i]() {
            fn_tramp(worker_mems[i].data());
        });
    }

    static void* s_functor_vt[8] = {
        nullptr, nullptr, nullptr, nullptr,
        reinterpret_cast<void*>(&FakeFunctor::destroy_inplace), // slot 4 (+0x20)
        reinterpret_cast<void*>(&FakeFunctor::destroy_delete),  // slot 5 (+0x28)
        reinterpret_cast<void*>(&FakeFunctor::execute),         // slot 6 (+0x30)
        nullptr
    };

    auto push_shared_task = [&](FakeFunctor* fn_obj, bool keep_handle_ref, uint8_t** out_task_ptr) {
        auto* task = static_cast<uint8_t*>(fn_slab_alloc(nullptr, 64u, 64u));
        std::memset(task, 0, 64u);
        *reinterpret_cast<void**>(task + mac_sched_off::kTaskFunctorPtrOff) = fn_obj;
        *reinterpret_cast<void**>(task + mac_sched_off::kTaskSlabPtrOff)    = nullptr;
        *reinterpret_cast<int32_t*>(task + mac_sched_off::kTaskRefCountOff) = keep_handle_ref ? 2 : 1;
        *reinterpret_cast<uint8_t*>(task + mac_sched_off::kTaskStateOff)    = 0u;
        if (out_task_ptr) *out_task_ptr = task;

        auto* sh_w   = reinterpret_cast<std::atomic<uint32_t>*>(container + mac_sched_off::kContainerWriteIdxOff);
        auto* sh_buf = reinterpret_cast<std::atomic<void*>*>(container + mac_sched_off::kContainerRingBufOff);
        const uint32_t idx  = sh_w->fetch_add(1u, std::memory_order_acq_rel);
        const uint32_t slot = mac_scramble_ring_idx(idx, 0x7FFFFu);
        sh_buf[slot].store(task, std::memory_order_release);
    };

    // 6A. Submit 1 long 3 ms task so 1 worker is busy (`executing_count == 1`) and the remaining
    // idle sentinel worker exercises the S4A1 sentinel sleep fix instead of spinning forever!
    std::atomic<int32_t> executed{0};
    FakeFunctor straggler{s_functor_vt, &executed, /*sleep_us=*/3000u};
    uint8_t* straggler_task = nullptr;
    push_shared_task(&straggler, /*keep_handle_ref=*/true, &straggler_task);
    fn_wake_cnt(subqueue, 1);

    alignas(64) uint8_t straggler_handle[0x40]{};
    *reinterpret_cast<uint8_t**>(straggler_handle + mac_sched_off::kTaskHandleTaskPtrOff) = straggler_task;
    *reinterpret_cast<uint8_t*>(straggler_handle + mac_sched_off::kTaskHandleFlagsOff)    = 1u;
    fn_spin(straggler_handle);

    auto* slab_free_fn = reinterpret_cast<void (*)(void*, void*)>(harness.find_detour("MacSched_TaskSlabFree"));
    slab_free_fn(nullptr, straggler_task);

    // 6B. Submit 500 micro-tasks in 10 waves of 50 tasks
    constexpr int kWaves = 10;
    constexpr int kPerWave = 50;
    std::vector<FakeFunctor> functors(kWaves * kPerWave, FakeFunctor{s_functor_vt, &executed, 0u});

    for (int w = 0; w < kWaves; ++w) {
        std::vector<uint8_t*> wave_tasks(kPerWave, nullptr);
        for (int i = 0; i < kPerWave; ++i) {
            push_shared_task(&functors[w * kPerWave + i], /*keep_handle_ref=*/true, &wave_tasks[i]);
        }
        fn_wake_cnt(subqueue, kPerWave / 2);
        for (int i = 0; i < kPerWave; ++i) {
            alignas(64) uint8_t h[0x40]{};
            *reinterpret_cast<uint8_t**>(h + mac_sched_off::kTaskHandleTaskPtrOff) = wave_tasks[i];
            *reinterpret_cast<uint8_t*>(h + mac_sched_off::kTaskHandleFlagsOff)    = 1u;
            fn_spin(h);
            slab_free_fn(nullptr, wave_tasks[i]);
        }
    }

    // Shut down all 4 workers cleanly
    for (int32_t i = 0; i < kNumWorkers; ++i) {
        reinterpret_cast<std::atomic<uint8_t>*>(
            worker_mems[i].data() + mac_sched_off::kWorkerShutdownStateOff)->store(2u, std::memory_order_release);
    }
    fn_wake(subqueue, 1);
    for (auto& t : threads) t.join();

    uint64_t total_active_us = 0;
    for (int32_t i = 0; i < kNumWorkers; ++i) {
        total_active_us += *reinterpret_cast<const uint64_t*>(
            worker_mems[i].data() + mac_sched_off::kWorkerActiveUsOff);
        uint8_t* s = slots + static_cast<size_t>(i) * mac_sched_off::kWaitSlotStride;
        reinterpret_cast<std::condition_variable*>(s + mac_sched_off::kWaitSlotCondOff)->~condition_variable();
        reinterpret_cast<std::mutex*>(s + mac_sched_off::kWaitSlotMutexOff)->~mutex();
    }

    const MacSchedulerTelemetry tel = get_mac_scheduler_telemetry();
    std::printf("  501 tasks executed=%d | active_us=%llu | exec_fast=%llu pop_hits=%llu sentinel_sleeps=%llu\n",
                executed.load(),
                static_cast<unsigned long long>(total_active_us),
                static_cast<unsigned long long>(tel.exec_tasks_fast),
                static_cast<unsigned long long>(tel.pop_fast_hits),
                static_cast<unsigned long long>(tel.pop_sentinel_sleeps));

    CHECK(executed.load() == 1 + kWaves * kPerWave, "all 501 tasks executed bit-exact once");
    CHECK(total_active_us > 1000ULL, "ExecuteTask accumulated active_us via 1-cycle CNTVCT_EL0");
    CHECK(tel.exec_tasks_fast == 501ULL && tel.pop_fast_hits == 501ULL, "telemetry tracks fast exec & pop counts");
    CHECK(tel.pop_sentinel_sleeps > 0ULL, "S4A1 sentinel worker cleanly slept instead of ldaddal spin-storming");

    MockHarness::custom_trampoline_body = nullptr;
    shutdown_opt_mac_scheduler();
}

// ============================================================================
// Test 7: CNTVCT_EL0 ShouldRenderMidTickQpc Gate (15 Hz + 5 ms Neg Cache + Pregate)
// ============================================================================

void test_midtick_cntvct_gate() {
    std::printf("\n[TEST 7] MacMidTickGate CNTVCT_EL0 15 Hz + 5 ms negative cache + pregate coordination\n");

    static uint64_t s_orig_calls   = 0;
    static uint32_t s_orig_ret     = 1u;
    static void*    s_last_idler   = nullptr;
    static double   s_last_margin  = 0.0;

    auto mock_orig = [](void* idler, double margin_sec) -> uint32_t {
        ++s_orig_calls;
        s_last_idler  = idler;
        s_last_margin = margin_sec;
        return s_orig_ret;
    };

    MacMidTickGate gate;
    constexpr uint64_t kFreq24MHz = 24000000ULL;
    gate.configure(/*hz=*/15, kFreq24MHz, /*neg_cache_ms=*/5u);
    CHECK(gate.min_interval_cnt == 1600000ULL && gate.neg_cache_cnt == 120000ULL,
          "24 MHz intervals: 15 Hz = 1,600,000 ticks (66.67 ms), 5 ms neg cache = 120,000 ticks");

    // 7A. First call allowed (AAPCS64 pointer + double margin preserved!)
    s_orig_calls = 0;
    s_orig_ret   = 1u;
    void* fake_idler = reinterpret_cast<void*>(0x12345678ULL);
    CHECK(gate.evaluate(fake_idler, 0.001, 1000000ULL, +mock_orig, true) == 1u, "first call allowed");
    CHECK(s_orig_calls == 1u && s_last_idler == fake_idler && s_last_margin == 0.001,
          "AAPCS64 (x0=idler, d0=margin_sec) passed accurately to orig");

    // 7B. Calls before 1,600,000 ticks (66.67 ms) fast-skipped in 0 orig calls
    CHECK(gate.evaluate(fake_idler, 0.001, 2599999ULL, +mock_orig, true) == 0u, "66.66 ms fast-skipped");
    CHECK(s_orig_calls == 1u && gate.fast_hz_skips.load() == 1ULL, "fast_hz_skips incremented with 0 orig calls");

    // 7C. After 66.67 ms, orig returns 0 (outer frame just rendered) -> 5 ms negative cache engages!
    s_orig_ret = 0u;
    CHECK(gate.evaluate(fake_idler, 0.001, 2600000ULL, +mock_orig, true) == 0u, "orig returns 0 at 66.67 ms");
    CHECK(s_orig_calls == 2u, "orig queried once when Hz window opened");

    // Simulate 10,000 rapid ShouldRenderMidTickQpc calls within the next 4.9 ms (< 120,000 ticks)
    for (uint64_t i = 1; i <= 10000ULL; ++i) {
        gate.evaluate(fake_idler, 0.001, 2600000ULL + i * 11ULL, +mock_orig, true);
    }
    CHECK(s_orig_calls == 2u && gate.neg_cache_skips.load() == 10000ULL,
          "5 ms negative cache absorbed 10,000 rapid calls with 0 orig calls");

    // After 5.0 ms (2,600,000 + 120,000 = 2,720,000), orig is queried again and returns 1
    s_orig_ret = 1u;
    CHECK(gate.evaluate(fake_idler, 0.001, 2720000ULL, +mock_orig, true) == 1u,
          "after 5 ms negative cache expiry, orig queried and render allowed");
    CHECK(s_orig_calls == 3u && gate.allowed_renders.load() == 2ULL, "second render allowed");

    // 7D. Cross-module `mac_set_midtick_pregate` coordination
    static bool s_allow_pregate = false;
    mac_set_midtick_pregate(+[]() -> bool { return s_allow_pregate; });
    CHECK(!mac_check_midtick_pregate(), "registered pregate returning false blocks midtick");
    CHECK(gate.evaluate(fake_idler, 0.001, 9000000ULL, +mock_orig, mac_check_midtick_pregate()) == 0u &&
          gate.pregate_skips.load() == 1ULL,
          "pregate=false short-circuits evaluate before orig");
    s_allow_pregate = true;
    CHECK(mac_check_midtick_pregate(), "registered pregate returning true allows midtick");
    mac_set_midtick_pregate(nullptr);
    CHECK(mac_check_midtick_pregate(), "clearing pregate restores default true");

    // 7E. target_hz == 0 suppresses all renders
    gate.configure(0, kFreq24MHz, 5u);
    CHECK(gate.evaluate(fake_idler, 0.001, 50000000ULL, +mock_orig, true) == 0u && s_orig_calls == 3u,
          "MTS_MIDTICK_RENDER_HZ=0 suppresses all mid-tick renders");
}

// ============================================================================
// Test 8: Clean Disable Pass-Through (MTS_OPT_SCHEDULER=0)
// ============================================================================

void test_clean_disable_passthrough() {
    std::printf("\n[TEST 8] Clean disable pass-through (MTS_OPT_SCHEDULER=0, 0 hooks installed)\n");

    ::setenv("MTS_OPT_SCHEDULER", "0", 1);
    ::setenv("MTS_MIDTICK_RENDER_HZ", "-1", 1);
    ::setenv("MTS_OPT_RENDER", "0", 1);

    MockHarness harness;
    MockHarness::instance = &harness;

    MacContext ctx{};
    ctx.exe_base       = MockHarness::kFakeExeBase;
    ctx.topo           = MacCpuTopology{10, 8, 2, 12ULL << 20, mac_read_cntfrq()};
    ctx.install_detour = &MockHarness::install_detour_cb;

    const MacModuleStatus st = init_opt_mac_scheduler(ctx);
    CHECK(!st.enabled && !st.installed && st.hooks_ok == 0u && harness.hooks.empty(),
          "MTS_OPT_SCHEDULER=0 + MTS_MIDTICK_RENDER_HZ=-1 installs 0 hooks");

    ::unsetenv("MTS_OPT_SCHEDULER");
    ::unsetenv("MTS_MIDTICK_RENDER_HZ");
    ::unsetenv("MTS_OPT_RENDER");
    shutdown_opt_mac_scheduler();
}

} // namespace

int main() {
    std::printf("=== Stage M1B: test_mac_scheduler (Apple Silicon arm64) ===\n");

    test_static_macho_signatures();
    test_taskslab_stress();
    test_amp_topology_and_qos();
    test_apple_isb_spin_wait();
    test_smart_wakeup_engine();
    test_end_to_end_worker_pool();
    test_midtick_cntvct_gate();
    test_clean_disable_passthrough();

    const int total = g_pass + g_fail;
    std::printf("\nPASS=%d FAIL=%d TOTAL=%d\n", g_pass, g_fail, total);
    return (g_fail == 0) ? 0 : 1;
}
