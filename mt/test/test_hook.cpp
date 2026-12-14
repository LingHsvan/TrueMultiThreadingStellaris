#include "../src/config.h"
#include "../src/hook.h"
#include "../src/mem_diag.h"
#include "../src/mt_module.h"
#include "../src/probe.h"
#include "../src/topology.h"

#include <atomic>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <emmintrin.h>
#include <thread>
#include <vector>
#include <windows.h>

#pragma optimize("", off)

static volatile uint64_t g_sink = 0;

__declspec(noinline) uint64_t fn_zero_arg() {
    volatile uint64_t acc = 0x123456789ABCDEF0ULL;
    for (int i = 0; i < 64; ++i) {
        acc ^= static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL;
    }
    g_sink = acc;
    return acc;
}

__declspec(noinline) uint64_t fn_eight_args(
    uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
    uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8)
{
    uint64_t r = a1 * 3ULL + a2 * 5ULL + a3 * 7ULL + a4 * 11ULL +
                 a5 * 13ULL + a6 * 17ULL + a7 * 19ULL + a8 * 23ULL;
    g_sink = r;
    return r;
}

__declspec(noinline) double fn_six_doubles(
    double d1, double d2, double d3, double d4, double d5, double d6)
{
    return d1 * 1.5 + d2 * 2.5 + d3 * 3.5 + d4 * 4.5 + d5 * 5.5 + d6 * 6.5;
}

__declspec(noinline) __m128i fn_vec128_ret(__m128i a, __m128i b) {
    return _mm_add_epi32(a, b);
}

__declspec(noinline) uint64_t fn_recursive(int n) {
    if (n <= 0) return 1;
    return static_cast<uint64_t>(n) + fn_recursive(n - 1);
}

__declspec(noinline) uint64_t fn_nested_inner(uint64_t x, uint64_t y, uint64_t z, uint64_t w, uint64_t s5) {
    return x ^ (y * 3ULL) ^ (z * 5ULL) ^ (w * 7ULL) ^ (s5 * 11ULL);
}

__declspec(noinline) uint64_t fn_nested_middle(uint64_t x, uint64_t s5) {
    return fn_nested_inner(x + 1, x + 2, x + 3, x + 4, s5) + 100ULL;
}

__declspec(noinline) uint64_t fn_nested_outer(uint64_t x) {
    return fn_nested_middle(x, 0xDEAD0001ULL) + fn_nested_middle(x + 10, 0xBEEF0002ULL);
}

__declspec(noinline) uint64_t fn_mt_submit(uint64_t v) {
    return v * 0x10001ULL + 7ULL;
}

__declspec(noinline) uint64_t fn_stage2b_inner_work(uint64_t x) {
    volatile uint64_t v = x * 17ULL + 3ULL;
    g_sink = v;
    return v;
}

__declspec(noinline) uint64_t fn_stage2b_skipped_inner(uint64_t x) {
    volatile uint64_t v = x * 29ULL + 5ULL;
    g_sink = v;
    return v;
}

__declspec(noinline) void fn_stage2b_advance_tick(uint8_t* fake_gs, int work_calls, bool clear_perf_at_end) {
    uint64_t acc = 0;
    for (int i = 0; i < work_calls; ++i) {
        acc += fn_stage2b_inner_work(static_cast<uint64_t>(i));
    }
    g_sink = acc;
    if (clear_perf_at_end && fake_gs) {
        fake_gs[0x95c] = 0;
    }
}

__declspec(noinline) uint64_t fn_detour_target(uint64_t a, uint64_t b) {
    volatile uint64_t r = a * 13ULL + b * 7ULL + 5ULL;
    g_sink = r;
    return r;
}

__declspec(noinline) uint64_t fn_tx_base_target(uint64_t x) {
    volatile uint64_t r = x * 3ULL + 1ULL;
    g_sink = r;
    return r;
}

__declspec(noinline) uint64_t fn_tx_target_a(uint64_t x) {
    volatile uint64_t r = x * 5ULL + 2ULL;
    g_sink = r;
    return r;
}

__declspec(noinline) uint64_t fn_tx_target_b(uint64_t x) {
    volatile uint64_t r = x * 11ULL + 4ULL;
    g_sink = r;
    return r;
}

#pragma optimize("", on)

using DetourTargetFn = uint64_t(*)(uint64_t, uint64_t);
static DetourTargetFn g_orig_detour_target = nullptr;
static uint64_t hk_detour_target(uint64_t a, uint64_t b) {
    return g_orig_detour_target(a, b) + 1000ULL;
}

static DetourTargetFn g_orig_page_tail_stub = nullptr;
static uint64_t hk_page_tail_stub(uint64_t a, uint64_t b) {
    return g_orig_page_tail_stub(a, b) + 1000ULL;
}

using TxUnaryFn = uint64_t(*)(uint64_t);
static TxUnaryFn g_orig_tx_base = nullptr;
static TxUnaryFn g_orig_tx_a    = nullptr;
static TxUnaryFn g_orig_tx_b    = nullptr;

static uint64_t hk_tx_base(uint64_t x) { return g_orig_tx_base(x) + 100ULL; }
static uint64_t hk_tx_a(uint64_t x)    { return g_orig_tx_a(x) + 200ULL; }
static uint64_t hk_tx_b(uint64_t x)    { return g_orig_tx_b(x) + 300ULL; }

static char g_last_hook_log[512] = {};
static void capture_hook_logf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(g_last_hook_log, sizeof(g_last_hook_log), fmt, ap);
    va_end(ap);
}

static void fake_opt_modules_json(char* buf, size_t cap, size_t* pos) {
    mts::mts_json_appendf(buf, cap, pos, "{\"distmatrix\": {\"enabled\": true}, \"allocator\": {\"enabled\": false}, \"scheduler\": {\"enabled\": true}}");
}

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
        ++g_failures; \
    } else { \
        std::printf("[PASS] %s\n", (msg)); \
    } \
} while (0)

int main() {
    std::printf("=== stellaris_mt Host Hook Engine, Detour & ABI Self-Test ===\n");

    mts::ProbeConfig cfg{};
    cfg.exe_base         = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    cfg.is_stellaris_exe = false;
    cfg.enable_profiling = true;
    wcscpy_s(cfg.out_json_path, L"build\\selftest_mt.json");
    wcscpy_s(cfg.log_path,      L"build\\selftest_mt.log");

    CHECK(mts::probe_core_init(cfg), "probe_core_init succeeded");
    CHECK(mts::hook_engine_init(cfg.exe_base), "hook_engine_init near-base slab allocated");
    mts::mts_set_hook_logger(&mts::probe_logf);
    mts::probe_set_opt_modules_json_cb(&fake_opt_modules_json);

    const uint64_t exp_zero   = fn_zero_arg();
    const uint64_t exp_8arg   = fn_eight_args(11, 22, 33, 44, 55, 66, 77, 88);
    const double   exp_6dbl   = fn_six_doubles(1.25, 2.5, 3.75, 4.125, 5.5, 6.25);
    const __m128i  v_a        = _mm_set_epi32(10, 20, 30, 40);
    const __m128i  v_b        = _mm_set_epi32(1, 2, 3, 4);
    const __m128i  exp_vec    = fn_vec128_ret(v_a, v_b);
    const uint64_t exp_rec    = fn_recursive(24);
    const uint64_t exp_nested = fn_nested_outer(42);

    mts::HookStatus st = mts::HookStatus::InvalidArg;
    int id_zero   = mts::probe_register_and_install_hook("fn_zero_arg",     0x1000, reinterpret_cast<uintptr_t>(&fn_zero_arg),     0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_zero >= 0, "Install hook: fn_zero_arg");
    int id_8arg   = mts::probe_register_and_install_hook("fn_eight_args",   0x2000, reinterpret_cast<uintptr_t>(&fn_eight_args),   0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_8arg >= 0, "Install hook: fn_eight_args");
    int id_6dbl   = mts::probe_register_and_install_hook("fn_six_doubles",  0x3000, reinterpret_cast<uintptr_t>(&fn_six_doubles),  0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_6dbl >= 0, "Install hook: fn_six_doubles");
    int id_vec    = mts::probe_register_and_install_hook("fn_vec128_ret",   0x4000, reinterpret_cast<uintptr_t>(&fn_vec128_ret),   0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_vec >= 0, "Install hook: fn_vec128_ret");
    int id_rec    = mts::probe_register_and_install_hook("fn_recursive",    0x5000, reinterpret_cast<uintptr_t>(&fn_recursive),    0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_rec >= 0, "Install hook: fn_recursive");
    int id_outer  = mts::probe_register_and_install_hook("fn_nested_outer", 0x6000, reinterpret_cast<uintptr_t>(&fn_nested_outer), 0, nullptr, 0, &st);
    int id_mid    = mts::probe_register_and_install_hook("fn_nested_mid",   0x6100, reinterpret_cast<uintptr_t>(&fn_nested_middle),0, nullptr, 0, &st);
    int id_inner  = mts::probe_register_and_install_hook("fn_nested_inner", 0x6200, reinterpret_cast<uintptr_t>(&fn_nested_inner), 0, nullptr, 0, &st);
    CHECK(id_outer >= 0 && id_mid >= 0 && id_inner >= 0 && st == mts::HookStatus::Ok, "Install hooks: nested outer/middle/inner");
    int id_mt     = mts::probe_register_and_install_hook("fn_mt_submit",    0x7000, reinterpret_cast<uintptr_t>(&fn_mt_submit), mts::kHookFlagSubmitBatchTask, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_mt >= 0, "Install hook: fn_mt_submit");

    CHECK(fn_zero_arg() == exp_zero, "0-arg hooked return matches baseline");
    CHECK(fn_eight_args(11, 22, 33, 44, 55, 66, 77, 88) == exp_8arg, "8-arg (4 reg + 4 stack) hooked return matches baseline");
    CHECK(std::fabs(fn_six_doubles(1.25, 2.5, 3.75, 4.125, 5.5, 6.25) - exp_6dbl) < 1e-12, "6-double (4 XMM + 2 stack, XMM0 ret) matches baseline");

    __m128i got_vec = fn_vec128_ret(v_a, v_b);
    CHECK(std::memcmp(&got_vec, &exp_vec, sizeof(__m128i)) == 0, "128-bit __m128i XMM0 return preserved");

    CHECK(fn_recursive(24) == exp_rec, "Recursive depth-25 hooked return matches baseline");
    mts::HookRuntimeStats rec_stats{};
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_rec), &rec_stats);
    CHECK(rec_stats.calls == 25, "Recursive depth-25 recorded exact 25 calls");

    CHECK(fn_nested_outer(42) == exp_nested, "Nested cross-hook return matches baseline");
    mts::HookRuntimeStats s_out{}, s_mid{}, s_in{};
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_outer), &s_out);
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_mid),   &s_mid);
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_inner), &s_in);
    CHECK(s_out.calls == 1 && s_mid.calls == 2 && s_in.calls == 2, "Nested cross-hook exact call counts (1/2/2)");

    SetLastError(0x1337CAFE);
    (void)fn_zero_arg();
    CHECK(GetLastError() == 0x1337CAFE, "GetLastError() preserved on warm thread");

    std::atomic<bool> cold_gle_ok{false};
    std::thread([&]() {
        SetLastError(0x0BADF00D);
        (void)fn_zero_arg();
        cold_gle_ok.store(GetLastError() == 0x0BADF00D);
    }).join();
    CHECK(cold_gle_ok.load(), "GetLastError() preserved on cold thread");

    // Multi-threaded stress
    constexpr uint64_t kPerThread = 20000;
    constexpr int      kWorkers   = 8;
    std::atomic<uint64_t> bad_results{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kWorkers; ++t) {
        threads.emplace_back([&, t]() {
            for (uint64_t i = 0; i < kPerThread; ++i) {
                uint64_t v = static_cast<uint64_t>(t) * 100000ULL + i;
                if (fn_mt_submit(v) != v * 0x10001ULL + 7ULL) bad_results.fetch_add(1);
            }
        });
    }
    for (uint64_t i = 0; i < kPerThread; ++i) {
        if (fn_mt_submit(i) != i * 0x10001ULL + 7ULL) bad_results.fetch_add(1);
    }
    for (auto& th : threads) th.join();

    mts::HookRuntimeStats mt_stats{};
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_mt), &mt_stats);
    uint64_t sub_main = 0, sub_worker = 0;
    mts::probe_get_submit_counts(&sub_main, &sub_worker);
    CHECK(bad_results.load() == 0, "MT stress: 180,000 concurrent calls exact");
    CHECK(mt_stats.main_thread_calls == kPerThread && mt_stats.worker_thread_calls == kWorkers * kPerThread,
          "MT stress: exact lock-free main vs worker call accounting");
    CHECK(sub_main == kPerThread && sub_worker == kWorkers * kPerThread,
          "MT stress: SubmitBatchTask main vs worker_nested counts exact");

    // Stage 3A helpers test: mts_install_detour + double-hook guard + probe skip + mts_apply_code_patch + mts_alloc_near_exec + env helpers
    {
        const uint64_t base_ret = fn_detour_target(10, 20);
        uint8_t sig[8] = {};
        std::memcpy(sig, reinterpret_cast<const void*>(&fn_detour_target), sizeof(sig));

        bool ok_detour = mts::mts_install_detour(
            "fn_detour_target",
            reinterpret_cast<uintptr_t>(&fn_detour_target),
            reinterpret_cast<void*>(&hk_detour_target),
            reinterpret_cast<void**>(&g_orig_detour_target),
            sig,
            sizeof(sig));
        CHECK(ok_detour && g_orig_detour_target != nullptr, "Stage 3A: mts_install_detour succeeded");
        CHECK(fn_detour_target(10, 20) == base_ret + 1000ULL, "Stage 3A: detoured function invokes original trampoline + adds 1000");

        // Double-hook guard MUST reject second detour AND probe hook on same target
        void* dummy_tramp = nullptr;
        bool dup_detour = mts::mts_install_detour(
            "fn_detour_target_dup",
            reinterpret_cast<uintptr_t>(&fn_detour_target),
            reinterpret_cast<void*>(&hk_detour_target),
            &dummy_tramp,
            nullptr, 0);
        CHECK(!dup_detour, "Stage 3A: mts_install_detour rejects double-hook on same address");

        mts::HookStatus dup_probe_st = mts::HookStatus::InvalidArg;
        mts::probe_register_and_install_hook(
            "fn_detour_probe_dup", 0x9000, reinterpret_cast<uintptr_t>(&fn_detour_target),
            0, nullptr, 0, &dup_probe_st);
        CHECK(dup_probe_st == mts::HookStatus::AlreadyHooked,
              "Stage 3A: probe_register_and_install_hook skips address already detoured by opt module");

        // mts_apply_code_patch + mts_alloc_near_exec
        void* stub = mts::mts_alloc_near_exec(cfg.exe_base, 64);
        CHECK(stub != nullptr, "Stage 3A: mts_alloc_near_exec returned near RWX memory");
        if (stub) {
            // mov eax, 42; ret -> patch to mov eax, 99; ret
            const uint8_t orig_code[6]  = {0xB8, 42, 0, 0, 0, 0xC3};
            const uint8_t patch_code[6] = {0xB8, 99, 0, 0, 0, 0xC3};
            const uint8_t wrong_exp[6]  = {0xB8, 77, 0, 0, 0, 0xC3};
            std::memcpy(stub, orig_code, sizeof(orig_code));
            FlushInstructionCache(GetCurrentProcess(), stub, 64);
            using IntFn = int(*)();
            auto fn = reinterpret_cast<IntFn>(stub);
            CHECK(fn() == 42, "Stage 3A: near exec stub returns 42 before patch");
            CHECK(!mts::mts_apply_code_patch("bad_patch", reinterpret_cast<uintptr_t>(stub), wrong_exp, patch_code, sizeof(patch_code)),
                  "Stage 3A: mts_apply_code_patch rejects mismatched expected_bytes");
            CHECK(mts::mts_apply_code_patch("good_patch", reinterpret_cast<uintptr_t>(stub), orig_code, patch_code, sizeof(patch_code)),
                  "Stage 3A: mts_apply_code_patch applies verified patch");
            CHECK(fn() == 99, "Stage 3A: near exec stub returns 99 after patch");
        }

        // Restore all detours & patches and verify original behavior returns
        mts::mts_uninstall_all_detours();
        CHECK(fn_detour_target(10, 20) == base_ret, "Stage 3A: mts_uninstall_all_detours restores original bytes cleanly");
        if (stub) {
            using IntFn = int(*)();
            CHECK(reinterpret_cast<IntFn>(stub)() == 42, "Stage 3A: mts_uninstall_all_detours restores patched bytes cleanly");
        }

        // Env var parsers
        SetEnvironmentVariableW(L"MTS_TEST_BOOL_1", L"1");
        SetEnvironmentVariableW(L"MTS_TEST_BOOL_0", L"0");
        SetEnvironmentVariableW(L"MTS_TEST_INT_14", L"14");
        SetEnvironmentVariableW(L"MTS_TEST_INT_NEG", L"-1");
        CHECK(mts::mts_env_bool(L"MTS_TEST_BOOL_1", false) == true &&
              mts::mts_env_bool(L"MTS_TEST_BOOL_0", true) == false &&
              mts::mts_env_bool(L"MTS_TEST_BOOL_UNSET_XYZ", true) == true &&
              mts::mts_env_int(L"MTS_TEST_INT_14", 0) == 14 &&
              mts::mts_env_int(L"MTS_TEST_INT_NEG", 99) == -1 &&
              mts::mts_env_int(L"MTS_TEST_INT_UNSET_XYZ", 123) == 123,
              "Stage 3A: mts_env_bool & mts_env_int parse values and defaults accurately");
    }

    // Stage 4: Plug-and-play stellaris_mt.ini parser & strict env-var-wins precedence tests
    {
        auto clear_env = [](const char* k) { SetEnvironmentVariableA(k, nullptr); };
        auto read_env = [](const char* k, char* out, size_t cap) -> bool {
            SetLastError(ERROR_SUCCESS);
            DWORD n = GetEnvironmentVariableA(k, out, static_cast<DWORD>(cap));
            return (n > 0 && n < cap);
        };

        // Clean slate for isolated test keys
        const char* test_keys[] = {
            "MTS_INI_TEST_BOOL", "MTS_INI_TEST_INT", "MTS_INI_TEST_OVERRIDE",
            "MTS_INI_TEST_DUP", "MTS_INI_TEST_QUOTED", "MTS_INI_TEST_LOWER",
            "MTS_INI_TEST_EMPTY", "MTS_INI_FILE_KEY1", "MTS_INI_FILE_KEY2",
            "NON_MTS_IGNORED_KEY"
        };
        for (const char* k : test_keys) clear_env(k);

        // Pre-set an env var that MUST NOT be overwritten by INI (env wins even when set to 0!)
        SetEnvironmentVariableA("MTS_INI_TEST_OVERRIDE", "0");

        // Buffer with UTF-8 BOM, CRLF/LF mix, sections, #/; comments, inline comments,
        // quotes, lowercase key, duplicate key (last wins within INI), non-MTS key, empty value
        const char ini_buf[] =
            "\xEF\xBB\xBF"
            "# Leading hash comment\r\n"
            "; Leading semicolon comment\n"
            "   \t  \r\n"
            "[core_stage3a]\r\n"
            "  MTS_INI_TEST_BOOL = 1   # inline hash comment\r\n"
            "MTS_INI_TEST_INT=12 ; inline semicolon comment\n"
            "MTS_INI_TEST_OVERRIDE = 1\r\n"
            "MTS_INI_TEST_DUP = 8\n"
            "MTS_INI_TEST_DUP = 16\n"
            "MTS_INI_TEST_QUOTED = \"C:\\temp\\my #1; log.txt\" # trailing comment\r\n"
            "mts_ini_test_lower = 1\n"
            "MTS_INI_TEST_EMPTY =   # empty value stays unset\n"
            "NON_MTS_IGNORED_KEY = 999\n"
            "MALFORMED_LINE_WITHOUT_EQUALS";

        mts::IniLoadResult r = mts::config_apply_ini_buffer(ini_buf, sizeof(ini_buf) - 1);
        char v_override[32] = {}, v_quoted[128] = {}, v_ignored[32] = {}, v_empty[32] = {};
        const bool has_override = read_env("MTS_INI_TEST_OVERRIDE", v_override, sizeof(v_override));
        const bool has_quoted   = read_env("MTS_INI_TEST_QUOTED",   v_quoted,   sizeof(v_quoted));
        const bool has_ignored  = read_env("NON_MTS_IGNORED_KEY",   v_ignored,  sizeof(v_ignored));
        const bool has_empty    = read_env("MTS_INI_TEST_EMPTY",    v_empty,    sizeof(v_empty));

        CHECK(r.keys_loaded == 5 && r.keys_skipped_env == 1 && r.keys_ignored == 3,
              "Stage 4 INI: exact loaded=5, skipped_env=1, ignored=3 counts");
        CHECK(mts::mts_env_bool(L"MTS_INI_TEST_BOOL", false) == true &&
              mts::mts_env_int(L"MTS_INI_TEST_INT", 0) == 12 &&
              mts::mts_env_bool(L"MTS_INI_TEST_LOWER", false) == true,
              "Stage 4 INI: trims whitespace, strips inline comments, handles UTF-8 BOM & lowercase MTS_*");
        CHECK(has_override && std::strcmp(v_override, "0") == 0,
              "Stage 4 INI: CRITICAL precedence - existing env var (=0) NOT overwritten by INI (=1)");
        CHECK(mts::mts_env_int(L"MTS_INI_TEST_DUP", 0) == 16,
              "Stage 4 INI: later duplicate key in same INI overrides earlier INI line (8 -> 16)");
        CHECK(has_quoted && std::strcmp(v_quoted, "C:\\temp\\my #1; log.txt") == 0,
              "Stage 4 INI: quoted value preserves internal spaces, #, and ; characters");
        CHECK(!has_ignored && !has_empty,
              "Stage 4 INI: non-MTS_* keys and empty values are ignored cleanly");

        // Missing file test -> found=false, zero side effects
        mts::IniLoadResult missing = mts::config_load_ini_file(L"C:\\nonexistent_dir_mts_404\\stellaris_mt.ini");
        CHECK(!missing.found && missing.keys_loaded == 0 && missing.keys_skipped_env == 0,
              "Stage 4 INI: missing file returns found=false with zero side effects");

        // Real temporary file on disk + env precedence
        wchar_t tmp_dir[MAX_PATH] = {};
        wchar_t tmp_ini[MAX_PATH] = {};
        DWORD td_len = GetTempPathW(MAX_PATH, tmp_dir);
        CHECK(td_len > 0 && td_len < MAX_PATH, "Stage 4 INI: GetTempPathW succeeded");
        if (td_len > 0 && td_len < MAX_PATH) {
            _snwprintf_s(tmp_ini, _TRUNCATE, L"%sstellaris_mt_selftest_%lu.ini", tmp_dir, GetCurrentProcessId());
            const char file_content[] =
                "[test]\r\n"
                "MTS_INI_FILE_KEY1 = 42\r\n"
                "MTS_INI_FILE_KEY2 = 99\r\n";
            HANDLE hf = CreateFileW(tmp_ini, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, file_content, static_cast<DWORD>(sizeof(file_content) - 1), &wr, nullptr);
                CloseHandle(hf);
            }
            SetEnvironmentVariableA("MTS_INI_FILE_KEY2", "7");
            mts::IniLoadResult fr = mts::config_load_ini_file(tmp_ini);
            DeleteFileW(tmp_ini);
            CHECK(fr.found && fr.keys_loaded == 1 && fr.keys_skipped_env == 1 &&
                  mts::mts_env_int(L"MTS_INI_FILE_KEY1", 0) == 42 &&
                  mts::mts_env_int(L"MTS_INI_FILE_KEY2", 0) == 7,
                  "Stage 4 INI: real file load applies unset key (=42) and respects pre-existing env (=7)");
        }

        // Module-relative lookup on test binary itself (no stellaris_mt.ini beside exe -> found=false, path ends with stellaris_mt.ini)
        mts::IniLoadResult mod_res = mts::config_load_ini_for_module(GetModuleHandleW(nullptr));
        const size_t path_len = std::strlen(mod_res.ini_path_utf8);
        constexpr const char kSuffix[] = "stellaris_mt.ini";
        constexpr size_t kSuffixLen = sizeof(kSuffix) - 1;
        CHECK(!mod_res.found && path_len >= kSuffixLen &&
              std::strcmp(mod_res.ini_path_utf8 + path_len - kSuffixLen, kSuffix) == 0,
              "Stage 4 INI: config_load_ini_for_module resolves <module_dir>\\stellaris_mt.ini cleanly");

        // Clean up test env vars
        for (const char* k : test_keys) clear_env(k);
    }

    // Topology + opt_modules JSON flush
    mts::CpuTopologyInfo topo = mts::query_cpu_topology();
    std::printf("  Host Topology: %s (vendor=%s amd=%d) | phys=%u logical=%u l3_groups=%u vcache_mask=0x%llx other_mask=0x%llx\n",
                topo.cpu_brand, topo.cpu_vendor, topo.is_amd_cpu ? 1 : 0,
                topo.physical_cores, topo.logical_processors, topo.l3_group_count,
                static_cast<unsigned long long>(topo.vcache_ccd_mask),
                static_cast<unsigned long long>(topo.other_ccd_mask));
    CHECK(topo.physical_cores > 0 && topo.logical_processors >= topo.physical_cores && topo.vcache_ccd_mask != 0,
          "CPU topology + vcache_ccd_mask valid");
    CHECK(mts::probe_flush_json("selftest", true), "probe_flush_json wrote build\\selftest_mt.json with opt_modules");

    // Stage 2B perf-window & CGameState snapshot test
    {
        mts::probe_test_clear_all();
        mts::ProbeConfig cfg2b{};
        cfg2b.exe_base             = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
        cfg2b.is_stellaris_exe     = false;
        cfg2b.allow_gamestate_read = true;
        cfg2b.enable_profiling     = true;
        cfg2b.only_perf_run        = true;
        cfg2b.skip_inner_hooks     = true;
        wcscpy_s(cfg2b.out_json_path, L"build\\selftest_mt_stage2b.json");
        wcscpy_s(cfg2b.log_path,      L"build\\selftest_mt_stage2b.log");

        CHECK(mts::probe_core_init(cfg2b), "Perf-window test: probe_core_init");
        mts::HookStatus s1 = mts::HookStatus::InvalidArg, s2 = mts::HookStatus::InvalidArg, s3 = mts::HookStatus::InvalidArg;
        int id_adv  = mts::probe_register_and_install_hook("AdvanceTick",    0x002ee290, reinterpret_cast<uintptr_t>(&fn_stage2b_advance_tick),  mts::kHookFlagAdvanceTick, nullptr, 0, &s1);
        int id_work = mts::probe_register_and_install_hook("OuterStage",     0x002ef750, reinterpret_cast<uintptr_t>(&fn_stage2b_inner_work),    mts::kHookFlagNone,        nullptr, 0, &s2);
        int id_skip = mts::probe_register_and_install_hook("ShipDailyRegen", 0x00db8920, reinterpret_cast<uintptr_t>(&fn_stage2b_skipped_inner), mts::kHookFlagInner,       nullptr, 0, &s3);
        CHECK(s1 == mts::HookStatus::Ok && s2 == mts::HookStatus::Ok && s3 == mts::HookStatus::SkippedInner,
              "Perf-window test: ShipDailyRegen cleanly skipped as inner hook");

        alignas(16) uint8_t fake_gs[0xA00] = {};
        const int32_t date_2700 = 0x029c55c0 + 2700 * 360 * 24;
        const int32_t v_fleets = 2450, v_ships = 48900, v_ctrys = 42, v_sys = 5000, v_cols = 512, v_pops = 31400, v_combats = 19;
        std::memcpy(fake_gs + 0x0c0, &date_2700, 4);
        std::memcpy(fake_gs + 0x2fc, &v_fleets,  4);
        std::memcpy(fake_gs + 0x344, &v_ships,   4);
        std::memcpy(fake_gs + 0x35c, &v_ctrys,   4);
        std::memcpy(fake_gs + 0x38c, &v_sys,     4);
        std::memcpy(fake_gs + 0x3ac, &v_cols,    4);
        std::memcpy(fake_gs + 0x43c, &v_pops,    4);
        std::memcpy(fake_gs + 0x514, &v_combats, 4);
        fake_gs[0x95c] = 0;

        fn_stage2b_advance_tick(fake_gs, 4, false);
        fake_gs[0x95c] = 1;
        fn_stage2b_advance_tick(fake_gs, 5, false);
        fn_stage2b_advance_tick(fake_gs, 3, true);
        fn_stage2b_advance_tick(fake_gs, 7, false);

        mts::HookRuntimeStats st_adv{}, st_work{}, st_skip{};
        mts::probe_get_hook_stats(static_cast<uint32_t>(id_adv),  &st_adv);
        mts::probe_get_hook_stats(static_cast<uint32_t>(id_work), &st_work);
        mts::probe_get_hook_stats(static_cast<uint32_t>(id_skip), &st_skip);
        mts::GalaxyEntitySnapshot gsnap = mts::probe_get_galaxy_snapshot();
        CHECK(st_adv.calls == 2 && st_work.calls == 8 && st_skip.calls == 0 &&
              gsnap.valid && gsnap.game_year == 2700 && gsnap.systems == 5000 && gsnap.ships == 48900,
              "Perf-window test: exact pure-window gating & entity snapshot");
    }

    // Issue #11: MTS_MEM_DIAG VirtualQuery + PrivateUsage snapshot, skipped INI key tracking & low-mem helper cap
    {
        mts::MemDiagSnapshot msnap = mts::mem_diag_capture_snapshot(GetModuleHandleW(nullptr));
        std::printf("  MemDiag Snapshot: PrivCommit=%.2fMB WS=%.2fMB VQPriv=%.2fMB Stacks=%u(%.2fMB) RWX=%u(%.2fMB) HookCommit=%zuKB\n",
                    msnap.private_usage_mb, msnap.working_set_mb, msnap.vq_commit_private_mb,
                    msnap.thread_stacks_count, msnap.thread_stacks_commit_mb,
                    msnap.rwx_slabs_count, msnap.rwx_slabs_commit_mb,
                    msnap.hook_slabs_commit_bytes / 1024u);
        CHECK(msnap.phys_total_mb > 0 && msnap.sys_commit_limit_mb >= msnap.phys_total_mb,
              "MemDiag GlobalMemoryStatusEx physical & commit limit valid");
        CHECK(msnap.private_usage_mb > 0.1 && msnap.working_set_mb > 0.1,
              "MemDiag K32GetProcessMemoryInfo PrivateUsage & WorkingSet valid");
        CHECK(msnap.vq_commit_total_mb >= msnap.vq_commit_private_mb &&
              msnap.vq_commit_private_mb > 0.1 &&
              msnap.thread_stacks_count >= 1 &&
              msnap.dll_image_bytes > 0,
              "MemDiag VirtualQuery breakdown & PE image inspection valid");

        SetEnvironmentVariableW(L"MTS_MEM_DIAG", L"1");
        mts::mem_diag_init(GetModuleHandleW(nullptr), &mts::probe_logf, nullptr);
        mts::mts_poll_periodic_maint();
        mts::mem_diag_shutdown();
        SetEnvironmentVariableW(L"MTS_MEM_DIAG", nullptr);

        // Verify INI skipped_keys_sample & duplicate_keys_overridden tracking
        SetEnvironmentVariableA("MTS_TEST_ISS11_SKIP", "1");
        const char* ini_iss11 =
            "MTS_TEST_ISS11_SKIP = 0\n"
            "MTS_TEST_ISS11_DUP = 4\n"
            "MTS_TEST_ISS11_DUP = 8\n";
        mts::IniLoadResult ir = mts::config_apply_ini_buffer(ini_iss11, std::strlen(ini_iss11));
        CHECK(ir.keys_skipped_env == 1 &&
              std::strstr(ir.skipped_keys_sample, "MTS_TEST_ISS11_SKIP") != nullptr &&
              ir.duplicate_keys_overridden == 1 &&
              mts::mts_env_int(L"MTS_TEST_ISS11_DUP", 0) == 8,
              "INI skipped_keys_sample & duplicate_keys_overridden tracking valid");
        SetEnvironmentVariableA("MTS_TEST_ISS11_SKIP", nullptr);
        SetEnvironmentVariableA("MTS_TEST_ISS11_DUP", nullptr);

        // Verify MTS_LOW_MEM_MODE helper-pool thread cap
        SetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", L"0");
        CHECK(!mts::mts_is_low_mem_mode_explicit() && mts::mts_cap_helper_pool_threads(8u) == 8u,
              "MTS_LOW_MEM_MODE=0 preserves default 8T helper pool");
        SetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", L"1");
        CHECK(mts::mts_is_low_mem_mode_explicit() &&
              mts::mts_is_low_memory_host() &&
              mts::mts_cap_helper_pool_threads(8u) == 4u &&
              mts::mts_cap_helper_pool_threads(2u) == 2u,
              "MTS_LOW_MEM_MODE=1 caps default helper pool threads at <= 4");
        SetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", nullptr);
    }

    // P0: VirtualQuery readability guard (MEM_RESERVE / PAGE_NOACCESS / PAGE_GUARD),
    //     two-page 4 KiB boundary tail stub & half-instruction safety, and HookTxMark LIFO rollback
    {
        CHECK(std::strcmp(mts::hook_status_str(mts::HookStatus::UnmappedTarget), "unmapped_target") == 0,
              "P0 HookStatus::UnmappedTarget string mapping == 'unmapped_target'");
        CHECK(!mts::mts_is_readable_range(0, 12) && mts::mts_readable_prefix_bytes(0, 12) == 0,
              "P0 mts_is_readable_range / mts_readable_prefix_bytes reject nullptr cleanly");

        // 1. Uncommitted MEM_RESERVE page + committed PAGE_NOACCESS page + PAGE_GUARD page
        void* rsv_region = VirtualAlloc(nullptr, 0x3000, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(rsv_region != nullptr, "P0 VirtualAlloc MEM_RESERVE 3-page test arena");
        if (rsv_region) {
            auto* rsv_base = static_cast<uint8_t*>(rsv_region);
            const uintptr_t unmapped_va = reinterpret_cast<uintptr_t>(rsv_base); // Page 0: MEM_RESERVE
            void* noaccess_page = VirtualAlloc(rsv_base + 0x1000, 0x1000, MEM_COMMIT, PAGE_NOACCESS);
            void* guard_page    = VirtualAlloc(rsv_base + 0x2000, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
            CHECK(noaccess_page != nullptr && guard_page != nullptr,
                  "P0 commit PAGE_NOACCESS and PAGE_GUARD test pages");

            if (guard_page) {
                std::memset(guard_page, 0x90, 64);
                DWORD old_p = 0;
                CHECK(VirtualProtect(guard_page, 0x1000, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old_p) != 0,
                      "P0 arm PAGE_GUARD on committed executable page");
            }

            const uint8_t dummy_sig[12]   = {0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90};
            const uint8_t dummy_patch[6]  = {0xB8, 1, 0, 0, 0, 0xC3};

            const uintptr_t bad_targets[3] = {
                unmapped_va,
                reinterpret_cast<uintptr_t>(rsv_base + 0x1000),
                reinterpret_cast<uintptr_t>(rsv_base + 0x2000)
            };
            const char* bad_labels[3] = {"MEM_RESERVE", "PAGE_NOACCESS", "PAGE_GUARD"};

            mts::mts_set_hook_logger(&capture_hook_logf);
            for (int k = 0; k < 3; ++k) {
                const uintptr_t va = bad_targets[k];
                CHECK(!mts::mts_is_readable_range(va, 12) && mts::mts_readable_prefix_bytes(va, 12) == 0,
                      "P0 readability helpers reject unreadable target page");

                mts::HookRecord rec_nosig{};
                mts::HookStatus st_nosig = mts::hook_install_raw(
                    va, reinterpret_cast<uintptr_t>(&hk_detour_target), nullptr, 0, &rec_nosig);
                mts::HookRecord rec_sig{};
                mts::HookStatus st_sig = mts::hook_install_raw(
                    va, reinterpret_cast<uintptr_t>(&hk_detour_target), dummy_sig, sizeof(dummy_sig), &rec_sig);
                CHECK(st_nosig == mts::HookStatus::UnmappedTarget &&
                      st_sig   == mts::HookStatus::UnmappedTarget,
                      "P0 hook_install_raw returns UnmappedTarget on MEM_RESERVE/PAGE_NOACCESS/PAGE_GUARD");

                void* out_tramp = nullptr;
                g_last_hook_log[0] = '\0';
                const bool det_ok = mts::mts_install_detour(
                    bad_labels[k], va, reinterpret_cast<void*>(&hk_detour_target),
                    &out_tramp, dummy_sig, sizeof(dummy_sig));
                CHECK(!det_ok && std::strstr(g_last_hook_log, "reason=unmapped_target") != nullptr,
                      "P0 mts_install_detour safely fails with reason=unmapped_target");

                g_last_hook_log[0] = '\0';
                const bool pat_ok = mts::mts_apply_code_patch(
                    bad_labels[k], va, dummy_patch, dummy_patch, sizeof(dummy_patch));
                CHECK(!pat_ok && std::strstr(g_last_hook_log, "reason=unmapped_target") != nullptr,
                      "P0 mts_apply_code_patch safely fails with reason=unmapped_target");
            }
            mts::mts_set_hook_logger(&mts::probe_logf);

            // Confirm PAGE_GUARD bit was NEVER tripped/consumed by our failed hook/patch calls!
            MEMORY_BASIC_INFORMATION guard_mbi{};
            CHECK(VirtualQuery(guard_page, &guard_mbi, sizeof(guard_mbi)) != 0 &&
                  (guard_mbi.Protect & PAGE_GUARD) != 0,
                  "P0 PAGE_GUARD remained intact (zero unauthorized memory reads)");

            VirtualFree(rsv_region, 0, MEM_RELEASE);
        }

        // 2. Two adjacent 4 KiB pages: page 0 PAGE_EXECUTE_READWRITE, page 1 MEM_RESERVE / PAGE_NOACCESS
        //    Reserve 64 KiB so page 1 [base+0x1000, base+0x2000) is guaranteed MEM_RESERVE & untouched by near-slab alloc.
        void* two_page_arena = VirtualAlloc(nullptr, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(two_page_arena != nullptr, "P0 VirtualAlloc 64 KiB arena for 2-page tail boundary test");
        if (two_page_arena) {
            auto* page0 = static_cast<uint8_t*>(
                VirtualAlloc(two_page_arena, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE));
            CHECK(page0 != nullptr, "P0 commit page 0 (4 KiB RWX) adjacent to unmapped page 1");
            if (page0) {
                std::memset(page0, 0xCC, 0x1000);
                uint8_t* const page0_end = page0 + 0x1000;

                // Case (2a): Complete 12-byte function right at `page0_end - 12`:
                //   48 8D 04 11   lea rax, [rcx + rdx]  (4B)
                //   48 83 C0 07   add rax, 7            (4B) -> 8B stolen, zero short branches, zero ret
                //   C3            ret                   (1B)
                //   90 90 90      nop * 3               (3B) -> exact 12B ending at page0_end!
                const uint8_t kTail12Stub[12] = {
                    0x48, 0x8D, 0x04, 0x11,
                    0x48, 0x83, 0xC0, 0x07,
                    0xC3, 0x90, 0x90, 0x90
                };
                uint8_t* const stub12_ptr = page0_end - 12;
                const uintptr_t stub12_va = reinterpret_cast<uintptr_t>(stub12_ptr);
                std::memcpy(stub12_ptr, kTail12Stub, sizeof(kTail12Stub));
                FlushInstructionCache(GetCurrentProcess(), stub12_ptr, sizeof(kTail12Stub));

                CHECK(mts::mts_readable_prefix_bytes(stub12_va, 32) == 12 &&
                      mts::mts_is_readable_range(stub12_va, 12) &&
                      !mts::mts_is_readable_range(stub12_va, 13),
                      "P0 page0_end - 12 reports exact 12 readable prefix bytes before unmapped page 1");

                auto tail_fn = reinterpret_cast<DetourTargetFn>(stub12_ptr);
                CHECK(tail_fn(10, 20) == 37ULL, "P0 page0_end - 12 stub baseline execution returns 37");

                g_orig_page_tail_stub = nullptr;
                const bool tail_hook_ok = mts::mts_install_detour(
                    "page0_tail_12b",
                    stub12_va,
                    reinterpret_cast<void*>(&hk_page_tail_stub),
                    reinterpret_cast<void**>(&g_orig_page_tail_stub),
                    kTail12Stub,
                    sizeof(kTail12Stub));
                CHECK(tail_hook_ok && g_orig_page_tail_stub != nullptr,
                      "P0 page0_end - 12 valid 12B stub detour succeeds without reading unmapped page 1");
                CHECK(tail_fn(10, 20) == 1037ULL,
                      "P0 page0_end - 12 detoured stub executes detour + trampoline accurately (1037)");

                CHECK(mts::mts_uninstall_detour(stub12_va) &&
                      !mts::mts_is_target_detoured(stub12_va) &&
                      std::memcmp(stub12_ptr, kTail12Stub, sizeof(kTail12Stub)) == 0 &&
                      tail_fn(10, 20) == 37ULL,
                      "P0 mts_uninstall_detour restores exact 12B prologue & baseline execution at page0_end - 12");

                // Case (2b): Half-instruction at `page0_end - 3` crossing into unmapped page 1
                uint8_t* const stub3_ptr = page0_end - 3;
                const uintptr_t stub3_va = reinterpret_cast<uintptr_t>(stub3_ptr);
                // First 3 bytes of 4-byte `48 83 C0 07` (`add rax, 7`), truncated by unmapped page 1
                stub3_ptr[0] = 0x48;
                stub3_ptr[1] = 0x83;
                stub3_ptr[2] = 0xC0;
                FlushInstructionCache(GetCurrentProcess(), stub3_ptr, 3);

                CHECK(mts::mts_readable_prefix_bytes(stub3_va, 32) == 3,
                      "P0 page0_end - 3 reports exact 3 readable prefix bytes");

                mts::HookRecord rec_half_nosig{};
                const mts::HookStatus st_half_nosig = mts::hook_install_raw(
                    stub3_va, reinterpret_cast<uintptr_t>(&hk_page_tail_stub), nullptr, 0, &rec_half_nosig);
                mts::HookRecord rec_half_sig{};
                const mts::HookStatus st_half_sig = mts::hook_install_raw(
                    stub3_va, reinterpret_cast<uintptr_t>(&hk_page_tail_stub), kTail12Stub, 12, &rec_half_sig);
                void* dummy_orig = nullptr;
                const bool det_half_ok = mts::mts_install_detour(
                    "page0_tail_half_3b", stub3_va, reinterpret_cast<void*>(&hk_page_tail_stub),
                    &dummy_orig, kTail12Stub, 12);
                const uint8_t cross_patch[6] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
                const bool pat_cross_ok = mts::mts_apply_code_patch(
                    "page0_tail_cross_patch", stub3_va, nullptr, cross_patch, sizeof(cross_patch));

                CHECK(st_half_nosig == mts::HookStatus::DecodeFailed &&
                      st_half_sig   == mts::HookStatus::UnmappedTarget &&
                      !det_half_ok &&
                      !pat_cross_ok,
                      "P0 page0_end - 3 truncated instruction & cross-page patch fail safely with 0 crash");

                // Also test 3 valid 1-byte NOPs at `page0_end - 3` (hits avail == 0 at page1 before reaching 5B)
                stub3_ptr[0] = 0x90;
                stub3_ptr[1] = 0x90;
                stub3_ptr[2] = 0x90;
                mts::HookRecord rec_3nop{};
                const mts::HookStatus st_3nop = mts::hook_install_raw(
                    stub3_va, reinterpret_cast<uintptr_t>(&hk_page_tail_stub), nullptr, 0, &rec_3nop);
                CHECK(st_3nop == mts::HookStatus::UnmappedTarget,
                      "P0 page0_end - 3 3xNOP (< 5B before unmapped page 1) returns UnmappedTarget safely");
            }
            VirtualFree(two_page_arena, 0, MEM_RELEASE);
        }

        // 3. HookTxMark transaction rollback: mixed detours + code patches restored in strict LIFO order & reinstallable
        {
            uint8_t orig_base_bytes[16] = {};
            uint8_t orig_a_bytes[16]    = {};
            uint8_t orig_b_bytes[16]    = {};
            std::memcpy(orig_base_bytes, reinterpret_cast<const void*>(&fn_tx_base_target), sizeof(orig_base_bytes));
            std::memcpy(orig_a_bytes,    reinterpret_cast<const void*>(&fn_tx_target_a),    sizeof(orig_a_bytes));
            std::memcpy(orig_b_bytes,    reinterpret_cast<const void*>(&fn_tx_target_b),    sizeof(orig_b_bytes));

            const uint64_t base_v0 = fn_tx_base_target(10); // 31
            const uint64_t a_v0    = fn_tx_target_a(10);    // 52
            const uint64_t b_v0    = fn_tx_target_b(10);    // 114

            uint8_t* tx_stubs = static_cast<uint8_t*>(mts::mts_alloc_near_exec(cfg.exe_base, 128));
            CHECK(tx_stubs != nullptr, "P0 TX test: allocate near exec stubs for code patches");
            if (tx_stubs) {
                uint8_t* const patch_pre_ptr = tx_stubs;
                uint8_t* const patch_tx_ptr  = tx_stubs + 32;
                const uint8_t code_11[6] = {0xB8, 11, 0, 0, 0, 0xC3};
                const uint8_t code_22[6] = {0xB8, 22, 0, 0, 0, 0xC3};
                const uint8_t code_42[6] = {0xB8, 42, 0, 0, 0, 0xC3};
                const uint8_t code_77[6] = {0xB8, 77, 0, 0, 0, 0xC3};
                const uint8_t code_99[6] = {0xB8, 99, 0, 0, 0, 0xC3};
                std::memcpy(patch_pre_ptr, code_11, sizeof(code_11));
                std::memcpy(patch_tx_ptr,  code_42, sizeof(code_42));
                FlushInstructionCache(GetCurrentProcess(), tx_stubs, 128);

                using IntStubFn = int(*)();
                auto fn_patch_pre = reinterpret_cast<IntStubFn>(patch_pre_ptr);
                auto fn_patch_tx  = reinterpret_cast<IntStubFn>(patch_tx_ptr);

                // Install pre-TX baseline detour & patch (MUST survive TX rollback!)
                CHECK(mts::mts_install_detour(
                          "tx_pre_base",
                          reinterpret_cast<uintptr_t>(&fn_tx_base_target),
                          reinterpret_cast<void*>(&hk_tx_base),
                          reinterpret_cast<void**>(&g_orig_tx_base),
                          orig_base_bytes, 12) &&
                      mts::mts_apply_code_patch(
                          "tx_pre_patch",
                          reinterpret_cast<uintptr_t>(patch_pre_ptr),
                          code_11, code_22, sizeof(code_22)),
                      "P0 TX test: install pre-transaction detour & code patch");

                const mts::HookTxMark mark = mts::mts_hook_tx_begin();

                // Interleave detours and overlapping sequential patches inside TX:
                //   (1) detour fn_tx_target_a
                //   (2) patch patch_tx_ptr: 42 -> 77
                //   (3) detour fn_tx_target_b
                //   (4) patch patch_tx_ptr: 77 -> 99 (proves reverse LIFO: 99 -> 77 -> 42!)
                const bool tx_ops_ok =
                    mts::mts_install_detour(
                        "tx_detour_a",
                        reinterpret_cast<uintptr_t>(&fn_tx_target_a),
                        reinterpret_cast<void*>(&hk_tx_a),
                        reinterpret_cast<void**>(&g_orig_tx_a),
                        orig_a_bytes, 12) &&
                    mts::mts_apply_code_patch(
                        "tx_patch_1",
                        reinterpret_cast<uintptr_t>(patch_tx_ptr),
                        code_42, code_77, sizeof(code_77)) &&
                    mts::mts_install_detour(
                        "tx_detour_b",
                        reinterpret_cast<uintptr_t>(&fn_tx_target_b),
                        reinterpret_cast<void*>(&hk_tx_b),
                        reinterpret_cast<void**>(&g_orig_tx_b),
                        orig_b_bytes, 12) &&
                    mts::mts_apply_code_patch(
                        "tx_patch_2",
                        reinterpret_cast<uintptr_t>(patch_tx_ptr),
                        code_77, code_99, sizeof(code_99));

                CHECK(tx_ops_ok &&
                      fn_tx_target_a(10) == a_v0 + 200ULL &&
                      fn_tx_target_b(10) == b_v0 + 300ULL &&
                      fn_patch_tx() == 99,
                      "P0 TX test: all interleaved detours and patches active before rollback");

                // Roll back everything after `mark` in reverse LIFO order!
                mts::mts_hook_tx_rollback(mark);

                CHECK(!mts::mts_is_target_detoured(reinterpret_cast<uintptr_t>(&fn_tx_target_a)) &&
                      !mts::mts_is_target_detoured(reinterpret_cast<uintptr_t>(&fn_tx_target_b)) &&
                      std::memcmp(reinterpret_cast<const void*>(&fn_tx_target_a), orig_a_bytes, sizeof(orig_a_bytes)) == 0 &&
                      std::memcmp(reinterpret_cast<const void*>(&fn_tx_target_b), orig_b_bytes, sizeof(orig_b_bytes)) == 0 &&
                      std::memcmp(patch_tx_ptr, code_42, sizeof(code_42)) == 0 &&
                      fn_tx_target_a(10) == a_v0 &&
                      fn_tx_target_b(10) == b_v0 &&
                      fn_patch_tx() == 42,
                      "P0 TX test: mts_hook_tx_rollback restores exact original bytes in reverse LIFO order");

                CHECK(mts::mts_is_target_detoured(reinterpret_cast<uintptr_t>(&fn_tx_base_target)) &&
                      fn_tx_base_target(10) == base_v0 + 100ULL &&
                      fn_patch_pre() == 22,
                      "P0 TX test: pre-transaction detour & patch before HookTxMark remain intact");

                // Verify rolled-back targets can be cleanly re-installed!
                g_orig_tx_a = nullptr;
                g_orig_tx_b = nullptr;
                const bool reinstall_ok =
                    mts::mts_install_detour(
                        "tx_detour_a_reinstall",
                        reinterpret_cast<uintptr_t>(&fn_tx_target_a),
                        reinterpret_cast<void*>(&hk_tx_a),
                        reinterpret_cast<void**>(&g_orig_tx_a),
                        orig_a_bytes, 12) &&
                    mts::mts_install_detour(
                        "tx_detour_b_reinstall",
                        reinterpret_cast<uintptr_t>(&fn_tx_target_b),
                        reinterpret_cast<void*>(&hk_tx_b),
                        reinterpret_cast<void**>(&g_orig_tx_b),
                        orig_b_bytes, 12) &&
                    mts::mts_apply_code_patch(
                        "tx_patch_reinstall",
                        reinterpret_cast<uintptr_t>(patch_tx_ptr),
                        code_42, code_77, sizeof(code_77));
                CHECK(reinstall_ok &&
                      fn_tx_target_a(10) == a_v0 + 200ULL &&
                      fn_tx_target_b(10) == b_v0 + 300ULL &&
                      fn_patch_tx() == 77,
                      "P0 TX test: rolled-back detours and code patches cleanly re-install and execute");

                mts::mts_uninstall_all_detours();
                CHECK(fn_tx_base_target(10) == base_v0 &&
                      fn_tx_target_a(10) == a_v0 &&
                      fn_tx_target_b(10) == b_v0 &&
                      fn_patch_pre() == 11 &&
                      fn_patch_tx() == 42,
                      "P0 TX test: final mts_uninstall_all_detours restores all pre-TX and reinstalled sites");
            }
        }
    }

    // Live test compiled stellaris_mt.dll version.dll proxy exports (if DLL already built)
    if (GetFileAttributesW(L"build\\stellaris_mt.dll") != INVALID_FILE_ATTRIBUTES) {
        HMODULE hDll = LoadLibraryW(L"build\\stellaris_mt.dll");
        CHECK(hDll != nullptr, "LoadLibraryW(build\\stellaris_mt.dll) succeeded");
        if (hDll) {
            using GetFileVersionInfoSizeWFn = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
            auto pSize = reinterpret_cast<GetFileVersionInfoSizeWFn>(GetProcAddress(hDll, "GetFileVersionInfoSizeW"));
            DWORD dummy = 0;
            CHECK(pSize != nullptr && pSize(L"C:\\Windows\\System32\\kernel32.dll", &dummy) > 0,
                  "stellaris_mt.dll version.dll proxy export live check succeeded");
            FreeLibrary(hDll);
        }
    }

    mts::probe_core_shutdown(false);

    std::printf("\n=== Self-Test Summary: %d failure(s) ===\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
