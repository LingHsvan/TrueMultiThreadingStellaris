// Standalone verification suite for mt/src/mem_diag.{h,cpp} (Issue #11 diagnostics):
//   1. Exact < 256 MiB mimalloc arena attribution via mi_is_in_heap_region even after
//      leading 32 MiB block MEM_DECOMMIT (eliminating misclassification into large>=16M).
//   2. HIGH_COMMIT_GUARD pre/post purge delta calculation and live mimalloc purge logging.
//   3. large>=16M PAGE_WRITECOMBINE/PAGE_NOCACHE split (gpu_wc_commit_mb + Top-4 blocks)
//      and MTS_MEM_DIAG=1 zero-heap VirtualAlloc >= 16 MiB caller-DLL attribution.

#include "hook.h"
#include "mem_diag.h"
#include "mt_module.h"

#include <mimalloc.h>

#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <windows.h>

namespace {

static int g_failures = 0;

#define CHECK(cond, msg, ...)                                                     \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "[FAIL] %s:%d: " msg "\n", __FILE__, __LINE__,   \
                         ##__VA_ARGS__);                                          \
            ++g_failures;                                                         \
        } else {                                                                  \
            std::printf("  [PASS] " msg "\n", ##__VA_ARGS__);                     \
        }                                                                         \
    } while (0)

static std::mutex               g_log_mtx;
static std::vector<std::string> g_captured_logs;

static void clear_captured_logs() {
    std::lock_guard<std::mutex> lk(g_log_mtx);
    g_captured_logs.clear();
}

static void capture_logf(const char* fmt, ...) {
    char buf[2048] = {};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    std::printf("    [LOG] %s\n", buf);
    std::lock_guard<std::mutex> lk(g_log_mtx);
    g_captured_logs.emplace_back(buf);
}

static bool logs_contain(const char* needle) {
    std::lock_guard<std::mutex> lk(g_log_mtx);
    for (const auto& line : g_captured_logs) {
        if (line.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

static std::string get_current_exe_lowercase_basename() {
    wchar_t wpath[MAX_PATH] = {};
    const DWORD n = GetModuleFileNameW(nullptr, wpath, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return "test_mem_diag.exe";
    }
    const wchar_t* base = wpath;
    for (DWORD i = 0; i < n; ++i) {
        if (wpath[i] == L'\\' || wpath[i] == L'/') {
            base = &wpath[i + 1];
        }
    }
    std::string out;
    for (const wchar_t* p = base; *p != L'\0'; ++p) {
        char c = (*p < 0x80) ? static_cast<char>(*p) : '?';
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
        out.push_back(c);
    }
    return out;
}

// ============================================================================
// Test 1: < 256 MiB mimalloc Arena With Decommitted Head Block -> mi_arenas
// ============================================================================
static void test_sub256m_mimalloc_decommitted_head_attribution() {
    std::printf("\n=== [Test 1] < 256 MiB mimalloc Arena Decommitted-Head Attribution ===\n");

    // Confirm real mimalloc static library is linked (not weak fallback)
    void* probe_ptr = mi_malloc(256);
    CHECK(probe_ptr != nullptr && mi_is_in_heap_region(probe_ptr),
          "mi_is_in_heap_region bound to real mimalloc v%d", mi_version());
    mi_free(probe_ptr);

    const mts::MemDiagSnapshot snap_before = mts::mem_diag_capture_snapshot(GetModuleHandleW(nullptr));

    // Reserve & commit an exact 128 MiB (< 256 MiB!) exclusive mimalloc arena
    constexpr size_t kArenaBytes = 128ULL * 1024ULL * 1024ULL;
    constexpr size_t kHeadDecommitBytes = 32ULL * 1024ULL * 1024ULL;
    mi_arena_id_t arena_id = 0;
    const int rsv_err = mi_reserve_os_memory_ex(
        kArenaBytes,
        true  /* commit */,
        false /* allow_large */,
        true  /* exclusive */,
        &arena_id);
    CHECK(rsv_err == 0, "mi_reserve_os_memory_ex(128 MiB) succeeded (err=%d, arena_id=%d)", rsv_err, arena_id);
    if (rsv_err != 0) {
        return;
    }

    size_t arena_size = 0;
    auto* arena_base = static_cast<uint8_t*>(mi_arena_area(arena_id, &arena_size));
    CHECK(arena_base != nullptr && arena_size == kArenaBytes,
          "mi_arena_area returned base=0x%llx size=%zu MiB (< 256 MiB)",
          static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(arena_base)),
          arena_size / (1024ULL * 1024ULL));
    if (!arena_base || arena_size < kArenaBytes) {
        return;
    }

    // Decommit the entire leading 32 MiB block at arena_base so first_commit_addr != a.base,
    // and poison offset +16/+20 of first_commit_addr so w20 != 6 (defeating old < 256 MiB heuristic!).
    const BOOL decommit_head_ok = VirtualFree(arena_base, kHeadDecommitBytes, MEM_DECOMMIT);
    CHECK(decommit_head_ok != FALSE, "VirtualFree(arena_base, 32 MiB, MEM_DECOMMIT) succeeded");

    uint8_t* first_commit = arena_base + kHeadDecommitBytes;
    const uint32_t fake_w16 = 0x11223344u;
    const uint32_t fake_w20 = 0xDEADBEEFu; // != 6
    std::memcpy(first_commit + 16, &fake_w16, sizeof(fake_w16));
    std::memcpy(first_commit + 20, &fake_w20, sizeof(fake_w20));

    CHECK(mi_is_in_heap_region(arena_base) && mi_is_in_heap_region(first_commit),
          "mi_is_in_heap_region recognizes both decommitted base and shifted first_commit_addr");

    const mts::MemDiagSnapshot snap_after = mts::mem_diag_capture_snapshot(GetModuleHandleW(nullptr));

    const double mi_commit_delta  = snap_after.mimalloc_arenas_commit_mb - snap_before.mimalloc_arenas_commit_mb;
    const double mi_reserve_delta = snap_after.mimalloc_arenas_reserve_mb - snap_before.mimalloc_arenas_reserve_mb;
    const double large16_delta    = snap_after.other_large_ge16m_commit_mb - snap_before.other_large_ge16m_commit_mb;

    CHECK(mi_commit_delta >= 95.0 && mi_commit_delta <= 97.0,
          "96 MiB remaining in 128 MiB decommitted-head arena attributed to mi_arenas (delta=+%.2f MiB)",
          mi_commit_delta);
    CHECK(mi_reserve_delta >= 31.0,
          "32 MiB decommitted head block counted in mi_arenas reserve (delta=+%.2f MiB)",
          mi_reserve_delta);
    CHECK(std::fabs(large16_delta) < 0.5,
          "0 MiB misclassified into large>=16M (large>=16M delta=%.2f MiB)",
          large16_delta);

    // Reclaim the remaining 96 MiB commit of our exclusive test arena
    (void)VirtualFree(first_commit, arena_size - kHeadDecommitBytes, MEM_DECOMMIT);
}

// ============================================================================
// Test 2: HIGH_COMMIT_GUARD Pre/Post Purge Delta & Live Purge Callback
// ============================================================================
static int g_purge_cb_invocations = 0;

static void test_purge_callback() noexcept {
    ++g_purge_cb_invocations;
    mi_collect(true);
}

static void test_high_commit_guard_pre_post_delta() {
    std::printf("\n=== [Test 2] HIGH_COMMIT_GUARD Pre/Post Purge Delta Verification ===\n");

    // 2A. Exact deterministic delta math
    mts::MemDiagSnapshot syn_pre{};
    mts::MemDiagSnapshot syn_post{};
    syn_pre.private_usage_mb           = 14520.5;
    syn_pre.mimalloc_arenas_commit_mb  = 4128.0;
    syn_post.private_usage_mb          = 10220.0;
    syn_post.mimalloc_arenas_commit_mb = 984.5;

    const mts::MemDiagPurgeDelta syn_delta = mts::mem_diag_compute_purge_delta(syn_pre, syn_post);
    CHECK(std::fabs(syn_delta.pre_priv_mb - 14520.5) < 1e-6 &&
          std::fabs(syn_delta.post_priv_mb - 10220.0) < 1e-6 &&
          std::fabs(syn_delta.freed_priv_mb - 4300.5) < 1e-6 &&
          std::fabs(syn_delta.pre_mi_mb - 4128.0) < 1e-6 &&
          std::fabs(syn_delta.post_mi_mb - 984.5) < 1e-6 &&
          std::fabs(syn_delta.freed_mi_mb - 3143.5) < 1e-6,
          "Deterministic pre/post delta exact: freed_priv=%.1fMB freed_mi=%.1fMB",
          syn_delta.freed_priv_mb, syn_delta.freed_mi_mb);

    // 2B. Default MTS_MEM_DIAG=0 installs ZERO VirtualAlloc hooks, while HIGH_COMMIT_GUARD
    //     captures live pre/post snapshots around g_purge_fn() and logs exact deltas.
    SetEnvironmentVariableW(L"MTS_MEM_DIAG", L"0");
    clear_captured_logs();
    g_purge_cb_invocations = 0;

    mi_option_set(mi_option_purge_decommits, 1);
    mi_option_set(mi_option_purge_delay, 60000); // Hold freed pages committed until forced purge

    mts::mem_diag_set_purge_cb(&test_purge_callback);
    mts::mem_diag_init(GetModuleHandleW(nullptr), &capture_logf, nullptr);
    CHECK(!mts::mem_diag_is_va_attribution_active(),
          "MTS_MEM_DIAG=0 installs 0 VirtualAlloc attribution hooks (zero default overhead)");

    // Allocate, touch, and free 12 x 4 MiB = 48 MiB in mimalloc so pages sit dirty & purgeable
    std::vector<void*> blocks;
    constexpr size_t kBlockBytes = 4ULL * 1024ULL * 1024ULL;
    for (int i = 0; i < 12; ++i) {
        auto* p = static_cast<uint8_t*>(mi_malloc(kBlockBytes));
        if (p) {
            for (size_t off = 0; off < kBlockBytes; off += 4096) {
                p[off] = static_cast<uint8_t>(i + 1);
            }
            blocks.push_back(p);
        }
    }
    CHECK(blocks.size() == 12, "Allocated and faulted 48 MiB across 12 mimalloc blocks");
    for (void* p : blocks) {
        mi_free(p);
    }
    blocks.clear();

    const mts::MemDiagPurgeDelta live_delta = mts::mem_diag_run_high_commit_guard();
    CHECK(g_purge_cb_invocations == 1, "HIGH_COMMIT_GUARD invoked registered purge callback once");
    CHECK(std::fabs((live_delta.pre_priv_mb - live_delta.post_priv_mb) - live_delta.freed_priv_mb) < 1e-6 &&
          std::fabs((live_delta.pre_mi_mb - live_delta.post_mi_mb) - live_delta.freed_mi_mb) < 1e-6,
          "Live guard delta self-consistent: pre_priv=%.1f post_priv=%.1f freed_priv=%.1f | pre_mi=%.1f post_mi=%.1f freed_mi=%.1f",
          live_delta.pre_priv_mb, live_delta.post_priv_mb, live_delta.freed_priv_mb,
          live_delta.pre_mi_mb, live_delta.post_mi_mb, live_delta.freed_mi_mb);
    CHECK(live_delta.freed_mi_mb >= 16.0 && live_delta.freed_priv_mb >= 16.0,
          "Live mimalloc forced purge reclaimed %.1f MiB mi_arenas / %.1f MiB PrivateUsage",
          live_delta.freed_mi_mb, live_delta.freed_priv_mb);

    char expected_frag[192] = {};
    std::snprintf(
        expected_frag,
        sizeof(expected_frag),
        "pre_priv_mb=%.1f post_priv_mb=%.1f freed_priv_mb=%.1f pre_mi_mb=%.1f post_mi_mb=%.1f freed_mi_mb=%.1f",
        live_delta.pre_priv_mb,
        live_delta.post_priv_mb,
        live_delta.freed_priv_mb,
        live_delta.pre_mi_mb,
        live_delta.post_mi_mb,
        live_delta.freed_mi_mb);
    CHECK(logs_contain("MEM_DIAG[HIGH_COMMIT_GUARD]") && logs_contain(expected_frag),
          "HIGH_COMMIT_GUARD log contains exact pre/post delta fields: %s", expected_frag);

    mts::mem_diag_shutdown();
    SetEnvironmentVariableW(L"MTS_MEM_DIAG", nullptr);
}

// ============================================================================
// Test 3: MTS_MEM_DIAG=1 VirtualAlloc >= 16 MiB Caller-DLL Attribution & WC Split
// ============================================================================
static __declspec(noinline) void* alloc_test_24mb_block(SIZE_T bytes) {
    return VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}

static void test_va_large_dll_attribution_and_wc_split() {
    std::printf("\n=== [Test 3] MTS_MEM_DIAG=1 VirtualAlloc >= 16 MiB Caller-DLL Attribution & WC Split ===\n");

    const std::string exe_name = get_current_exe_lowercase_basename();
    std::printf("  Current test executable basename: %s\n", exe_name.c_str());

    SetEnvironmentVariableW(L"MTS_MEM_DIAG", L"1");
    clear_captured_logs();
    mts::mem_diag_init(GetModuleHandleW(nullptr), &capture_logf, nullptr);
    CHECK(mts::mem_diag_is_va_attribution_active(),
          "MTS_MEM_DIAG=1 activated VirtualAlloc >= 16 MiB caller-DLL attribution hooks");

    const mts::MemDiagSnapshot snap0 = mts::mem_diag_capture_snapshot(GetModuleHandleW(nullptr));

    // Allocate 24 MiB VirtualAlloc block from current test EXE and verify GetLastError preservation
    constexpr SIZE_T k24Mb = 24ULL * 1024ULL * 1024ULL;
    SetLastError(0x13572468u);
    void* blk24 = alloc_test_24mb_block(k24Mb);
    const DWORD gle_after_alloc = GetLastError();
    CHECK(blk24 != nullptr, "Allocated 24 MiB RW VirtualAlloc block @ 0x%llx",
          static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(blk24)));
    CHECK(gle_after_alloc == 0x13572468u,
          "hk_VirtualAlloc preserved GetLastError() (0x%08lx)", static_cast<unsigned long>(gle_after_alloc));
    if (!blk24) {
        mts::mem_diag_shutdown();
        SetEnvironmentVariableW(L"MTS_MEM_DIAG", nullptr);
        return;
    }

    std::memset(blk24, 0xA5, 65536);

    clear_captured_logs();
    const mts::MemDiagSnapshot snap_24m = mts::mem_diag_capture_snapshot(GetModuleHandleW(nullptr));
    mts::mem_diag_log_snapshot("va_24m_live");

    CHECK((snap_24m.other_large_ge16m_commit_mb - snap0.other_large_ge16m_commit_mb) >= 23.9,
          "VirtualQuery large>=16M bucket increased by +%.1f MiB",
          snap_24m.other_large_ge16m_commit_mb - snap0.other_large_ge16m_commit_mb);

    bool found_top4_24m = false;
    for (uint32_t i = 0; i < snap_24m.large_ge16m_top_count; ++i) {
        if (snap_24m.large_ge16m_top4[i].base == reinterpret_cast<uintptr_t>(blk24) &&
            snap_24m.large_ge16m_top4[i].commit_bytes == k24Mb &&
            (snap_24m.large_ge16m_top4[i].protect & PAGE_READWRITE) != 0)
        {
            found_top4_24m = true;
            break;
        }
    }
    CHECK(found_top4_24m, "Top-4 large>=16M table recorded 24.0 MiB PAGE_READWRITE block");

    bool found_exe_24m = false;
    for (uint32_t i = 0; i < snap_24m.large16m_dll_count; ++i) {
        const auto& e = snap_24m.large16m_by_dll[i];
        if (_stricmp(e.dll_name, exe_name.c_str()) == 0) {
            CHECK(e.active_bytes == k24Mb && e.active_count == 1u && std::fabs(e.active_mb - 24.0) < 0.05,
                  "Caller module '%s' attributed exact 24.0 MiB (bytes=%llu, count=%u)",
                  e.dll_name, static_cast<unsigned long long>(e.active_bytes), e.active_count);
            found_exe_24m = true;
            break;
        }
    }
    CHECK(found_exe_24m, "large16m_by_dll snapshot contains current test EXE '%s'", exe_name.c_str());

    char expected_dll_tag[128] = {};
    std::snprintf(expected_dll_tag, sizeof(expected_dll_tag), "%s:24.0MB(1)", exe_name.c_str());
    CHECK(logs_contain("large16m_by_dll=[") && logs_contain(expected_dll_tag),
          "[MEM_DIAG] log output includes large16m_by_dll entry '%s'", expected_dll_tag);

    // Verify PAGE_WRITECOMBINE / PAGE_NOCACHE split into gpu_wc_commit_mb
    constexpr SIZE_T k20Mb = 20ULL * 1024ULL * 1024ULL;
    void* blk_wc = VirtualAlloc(nullptr, k20Mb, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_WRITECOMBINE);
    if (!blk_wc) {
        blk_wc = VirtualAlloc(nullptr, k20Mb, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_NOCACHE);
    }
    CHECK(blk_wc != nullptr, "Allocated 20 MiB PAGE_WRITECOMBINE/PAGE_NOCACHE block");
    if (blk_wc) {
        const mts::MemDiagSnapshot snap_wc = mts::mem_diag_capture_snapshot(GetModuleHandleW(nullptr));
        CHECK((snap_wc.gpu_wc_commit_mb - snap_24m.gpu_wc_commit_mb) >= 19.9 &&
              std::fabs(snap_wc.other_large_ge16m_commit_mb - snap_24m.other_large_ge16m_commit_mb) < 0.5,
              "20 MiB WC/NC block split cleanly into gpu_wc_commit_mb (+%.1f MiB) without inflating normal large>=16M",
              snap_wc.gpu_wc_commit_mb - snap_24m.gpu_wc_commit_mb);
        const BOOL free_wc_ok = VirtualFree(blk_wc, 0, MEM_RELEASE);
        CHECK(free_wc_ok != FALSE, "VirtualFree(blk_wc, 0, MEM_RELEASE) succeeded");
    }

    // Release the 24 MiB block and verify attribution returns strictly to zero
    SetLastError(0x24681357u);
    const BOOL free24_ok = VirtualFree(blk24, 0, MEM_RELEASE);
    const DWORD gle_after_free = GetLastError();
    CHECK(free24_ok != FALSE, "VirtualFree(blk24, 0, MEM_RELEASE) succeeded");
    CHECK(gle_after_free == 0x24681357u,
          "hk_VirtualFree preserved GetLastError() (0x%08lx)", static_cast<unsigned long>(gle_after_free));

    clear_captured_logs();
    const mts::MemDiagSnapshot snap_freed = mts::mem_diag_capture_snapshot(GetModuleHandleW(nullptr));
    mts::mem_diag_log_snapshot("va_24m_freed");

    uint64_t remaining_exe_bytes = 0;
    for (uint32_t i = 0; i < snap_freed.large16m_dll_count; ++i) {
        if (_stricmp(snap_freed.large16m_by_dll[i].dll_name, exe_name.c_str()) == 0) {
            remaining_exe_bytes = snap_freed.large16m_by_dll[i].active_bytes;
        }
    }
    CHECK(remaining_exe_bytes == 0 && snap_freed.large16m_dll_count == 0,
          "Caller-DLL active bytes returned strictly to 0 after VirtualFree (dll_count=%u)",
          snap_freed.large16m_dll_count);
    CHECK(logs_contain("large16m_by_dll=[none]"),
          "[MEM_DIAG] log output reports large16m_by_dll=[none] after VirtualFree");

    mts::mem_diag_shutdown();
    SetEnvironmentVariableW(L"MTS_MEM_DIAG", nullptr);
    CHECK(!mts::mem_diag_is_va_attribution_active(),
          "mem_diag_shutdown deactivated VirtualAlloc attribution cleanly");
}

} // namespace

int main() {
    std::printf("=== stellaris_mt Memory Diagnostics & Exact Attribution Suite (test_mem_diag) ===\n");

    const uintptr_t exe_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    CHECK(mts::hook_engine_init(exe_base), "hook_engine_init succeeded");

    test_sub256m_mimalloc_decommitted_head_attribution();
    test_high_commit_guard_pre_post_delta();
    test_va_large_dll_attribution_and_wc_split();

    std::printf("\n=== test_mem_diag Summary: %d failure(s) ===\n", g_failures);
    return (g_failures == 0) ? 0 : 1;
}
