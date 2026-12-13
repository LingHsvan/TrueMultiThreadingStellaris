#include "probe.h"
#include "mt_module.h"
#include "version_info.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <intrin.h>

namespace mts {

namespace {

// Verified Stellaris Corona Borealis v4.6.2 (9281) PE TLS & CGameState / CEntityPool offsets
constexpr uintptr_t kExeTlsIndexRva      = 0x0334f560ULL;
constexpr uintptr_t kTlsSThreadInfoInit  = 0x10630ULL;
constexpr uintptr_t kTlsSThreadInfoMain  = 0x10648ULL;
constexpr uintptr_t kTlsWorkerInit       = 0x10650ULL;
constexpr uintptr_t kTlsWorkerFlag       = 0x10658ULL;

constexpr uintptr_t kGameStateDateTicks  = 0x0c0ULL;
constexpr uintptr_t kGameStateFleets     = 0x2fcULL;
constexpr uintptr_t kGameStateShips      = 0x344ULL;
constexpr uintptr_t kGameStateCountries  = 0x35cULL;
constexpr uintptr_t kGameStateSystems    = 0x38cULL;
constexpr uintptr_t kGameStateColonies   = 0x3acULL;
constexpr uintptr_t kGameStatePopGroups  = 0x43cULL;
constexpr uintptr_t kGameStateCombats    = 0x514ULL;
constexpr uintptr_t kGameStatePerfActive = 0x95cULL;

constexpr uintptr_t kPlanetPoolGlobalRva = 0x0335a388ULL;

// Verified Stellaris Circinus v3.14.1592653 (b9c5) CGameState / CEntityPool / CPdxTaskPool offsets
constexpr uintptr_t kV314GameStateDateTicks   = 0x0a8ULL;
constexpr uintptr_t kV314GameStateColonies    = 0x44cULL; // CPlanetManager+0x14 active colonies
constexpr uintptr_t kV314GameStateFleets      = 0x4b4ULL;
constexpr uintptr_t kV314GameStateShips       = 0x4fcULL;
constexpr uintptr_t kV314GameStateCountries   = 0x514ULL;
constexpr uintptr_t kV314GameStateSystems     = 0x544ULL;
constexpr uintptr_t kV314GameStatePops        = 0x5dcULL; // CPop active array
constexpr uintptr_t kV314GameStateImpl        = 0x838ULL; // CGameStateImpl*
constexpr uintptr_t kV314ImplCombats          = 0xc7cULL; // CCombat active array inside CGameStateImpl
constexpr uintptr_t kV314GameStatePerfActive  = 0xa24ULL;

constexpr uintptr_t kV314PlanetPoolGlobalRva  = 0x02c11878ULL;
constexpr uintptr_t kV314EnableTaskThreadsRva = 0x0228fb40ULL;
constexpr uintptr_t kV314NormalWorkersRva     = 0x02b0c75cULL; // 0x02b0c680 + 0xdc ("Short Task")
constexpr uintptr_t kV314BelowNormalWorkersRva = 0x02b0ca5cULL; // 0x02b0c980 + 0xdc ("Long Task")
constexpr uintptr_t kV314TaskThreadCountRva   = 0x02c08268ULL;

constexpr int32_t   kDateEpochTicks      = 0x029c55c0;

struct HookEntry {
    char       name[64]   = {};
    uint32_t   rva        = 0;
    uint32_t   flags      = 0;
    HookRecord record     = {};
    bool       registered = false;
};

struct ShadowFrame {
    uintptr_t orig_ret_addr   = 0;
    uintptr_t entry_rsp       = 0;
    uintptr_t arg1_rcx        = 0;
    uint64_t  start_qpc       = 0;
    uint32_t  hook_id         = 0;
    uint8_t   was_perf_active = 0;
    uint8_t   is_worker_call  = 0;
    uint8_t   pad[2]          = {};
};

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) ThreadSlot {
    uint32_t    tid                         = 0;
    uint32_t    shadow_depth                = 0;
    uint32_t    shadow_overflows            = 0;
    uint32_t    stale_unwinds               = 0;
    uint64_t    submit_main_count           = 0;
    uint64_t    submit_worker_nested_count  = 0;
    ShadowFrame shadow_stack[kMaxShadowDepth] = {};

    struct PerHook {
        uint64_t main_calls     = 0;
        uint64_t main_qpc       = 0;
        uint64_t main_max_qpc   = 0;
        uint64_t worker_calls   = 0;
        uint64_t worker_qpc     = 0;
        uint64_t worker_max_qpc = 0;
    } hooks[kMaxHooks] = {};
};
#pragma warning(pop)

ProbeConfig       g_cfg                 = {};
CpuTopologyInfo   g_topo                = {};
HookEntry         g_hooks[kMaxHooks]    = {};
uint32_t          g_hook_count          = 0;
uint32_t          g_hooks_installed     = 0;
uint32_t          g_hooks_skipped       = 0;

alignas(64) ThreadSlot g_thread_slots[kMaxThreads] = {};
volatile LONG          g_thread_slot_count         = 0;

DWORD             g_tls_idx             = TLS_OUT_OF_INDEXES;
bool              g_fast_teb_tls        = false;
constexpr size_t  kTebTlsSlotsOffset    = 0x1480;

int64_t           g_qpc_freq            = 1;
int64_t           g_init_qpc            = 0;
volatile DWORD    g_main_tid            = 0;
volatile LONG     g_bench_completed     = 0;
volatile LONG     g_final_flushed       = 0;
volatile LONG     g_stop_flush_thread   = 0;
volatile int64_t  g_last_monthly_flush_qpc = 0;

volatile LONG     g_perf_window_active     = 1;
uint8_t           g_prev_perf_active       = 0;
volatile int64_t  g_perf_window_start_qpc  = 0;
volatile int64_t  g_perf_window_end_qpc    = 0;

volatile uintptr_t   g_last_gamestate_ptr  = 0;
GalaxyEntitySnapshot g_galaxy_snapshot     = {};

OptModulesJsonCallback g_opt_modules_json_cb = nullptr;

HANDLE            g_flush_thread        = nullptr;
SRWLOCK           g_io_lock             = SRWLOCK_INIT;
SRWLOCK           g_log_lock            = SRWLOCK_INIT;

char              g_json_buf[192 * 1024] = {};

using ShowWindowFn          = BOOL(WINAPI*)(HWND, int);
using SetForegroundWindowFn = BOOL(WINAPI*)(HWND);
using SetActiveWindowFn     = HWND(WINAPI*)(HWND);
using FlashWindowExFn       = BOOL(WINAPI*)(PFLASHWINFO);
using SetWindowPosFn        = BOOL(WINAPI*)(HWND, HWND, int, int, int, int, UINT);

ShowWindowFn          g_orig_ShowWindow          = nullptr;
SetForegroundWindowFn g_orig_SetForegroundWindow = nullptr;
SetActiveWindowFn     g_orig_SetActiveWindow     = nullptr;
FlashWindowExFn       g_orig_FlashWindowEx       = nullptr;
SetWindowPosFn        g_orig_SetWindowPos        = nullptr;

static inline uint64_t read_qpc() {
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return static_cast<uint64_t>(li.QuadPart);
}

static inline ThreadSlot* get_thread_slot_fast() {
    if (g_fast_teb_tls) {
        return reinterpret_cast<ThreadSlot*>(__readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_tls_idx * 8)));
    }
    if (g_tls_idx == TLS_OUT_OF_INDEXES) {
        return nullptr;
    }
    DWORD gle = GetLastError();
    auto* slot = static_cast<ThreadSlot*>(TlsGetValue(g_tls_idx));
    SetLastError(gle);
    return slot;
}

static ThreadSlot* get_or_alloc_thread_slot() {
    ThreadSlot* slot = get_thread_slot_fast();
    if (slot) {
        return slot;
    }
    if (g_tls_idx == TLS_OUT_OF_INDEXES) {
        return nullptr;
    }
    DWORD gle = GetLastError();
    LONG idx = InterlockedIncrement(&g_thread_slot_count) - 1;
    if (idx < 0 || static_cast<uint32_t>(idx) >= kMaxThreads) {
        SetLastError(gle);
        return nullptr;
    }
    slot = &g_thread_slots[idx];
    slot->tid = GetCurrentThreadId();
    TlsSetValue(g_tls_idx, slot);
    SetLastError(gle);
    return slot;
}

static inline uintptr_t query_perf_active_offset() noexcept {
    return (g_cfg.target_build == StellarisTarget::V314_B9C5)
        ? kV314GameStatePerfActive
        : kGameStatePerfActive;
}

static StellarisPoolInfo query_stellaris_pool_v314(uintptr_t exe_base) {
    StellarisPoolInfo out{};
    if (!exe_base) {
        return out;
    }

    const volatile uint8_t* enable_ptr = reinterpret_cast<const volatile uint8_t*>(exe_base + kV314EnableTaskThreadsRva);
    out.enable_task_threads = (*enable_ptr != 0);

    const int32_t normal_w = *reinterpret_cast<const volatile int32_t*>(exe_base + kV314NormalWorkersRva);
    const int32_t below_w  = *reinterpret_cast<const volatile int32_t*>(exe_base + kV314BelowNormalWorkersRva);
    const int32_t task_cnt = *reinterpret_cast<const volatile int32_t*>(exe_base + kV314TaskThreadCountRva);

    out.abovenormal_workers = 0;
    out.normal_workers      = (normal_w >= 0 && normal_w <= 256) ? normal_w : 0;
    out.belownormal_workers = (below_w >= 0 && below_w <= 256) ? below_w : 0;
    out.pool_initialized    = (out.normal_workers > 0 || out.belownormal_workers > 0);
    if (out.pool_initialized) {
        const int32_t p = (task_cnt > 0 && task_cnt <= 256) ? task_cnt : out.normal_workers;
        out.parallelfor_participants = p + 1;
    }
    return out;
}

static inline uintptr_t get_stellaris_tls_block() {
    if (!g_cfg.is_stellaris_exe || !g_cfg.exe_base || g_cfg.target_build != StellarisTarget::V462_9281) {
        return 0;
    }
    const uint32_t exe_tls_idx = *reinterpret_cast<const uint32_t*>(g_cfg.exe_base + kExeTlsIndexRva);
    const auto* tls_array = reinterpret_cast<const uintptr_t*>(__readgsqword(0x58));
    if (!tls_array) {
        return 0;
    }
    return tls_array[exe_tls_idx];
}

static inline bool is_current_thread_worker() {
    if (g_cfg.is_stellaris_exe && g_cfg.target_build == StellarisTarget::V462_9281) {
        uintptr_t tls = get_stellaris_tls_block();
        if (tls) {
            uint32_t init_flags = *reinterpret_cast<const uint32_t*>(tls + kTlsWorkerInit);
            if ((init_flags & 1u) != 0) {
                return (*reinterpret_cast<const uint8_t*>(tls + kTlsWorkerFlag)) != 0;
            }
            uint32_t main_init = *reinterpret_cast<const uint32_t*>(tls + kTlsSThreadInfoInit);
            if ((main_init & 1u) != 0) {
                return (*reinterpret_cast<const uint8_t*>(tls + kTlsSThreadInfoMain)) == 0;
            }
        }
    }
    DWORD main_tid = g_main_tid;
    if (main_tid != 0) {
        return GetCurrentThreadId() != main_tid;
    }
    return false;
}

static inline void decode_stellaris_date(int32_t date_ticks, int32_t* out_y, int32_t* out_m, int32_t* out_d) {
    const int32_t raw_days = (date_ticks - kDateEpochTicks) / 24;
    int32_t year = raw_days / 360;
    if (raw_days < 0 && ((-raw_days) % 360) != 0) {
        --year;
    }
    int32_t doy = raw_days - year * 360;
    if (doy < 0) doy = 0;
    *out_y = year;
    *out_m = 1 + (doy / 30);
    *out_d = 1 + (doy % 30);
}

static int32_t count_planet_pool_active() {
    if (!g_cfg.is_stellaris_exe || !g_cfg.exe_base) {
        return -1;
    }
    uintptr_t pool_rva = 0;
    if (g_cfg.target_build == StellarisTarget::V462_9281) {
        pool_rva = kPlanetPoolGlobalRva;
    } else if (g_cfg.target_build == StellarisTarget::V314_B9C5) {
        pool_rva = kV314PlanetPoolGlobalRva;
    } else {
        return -1;
    }
    const uintptr_t pool = *reinterpret_cast<const volatile uintptr_t*>(g_cfg.exe_base + pool_rva);
    if (pool <= 0x10000ULL) {
        return -1;
    }
    const uint32_t  cap     = *reinterpret_cast<const volatile uint32_t*>(pool + 0x20ULL);
    const uintptr_t entries = *reinterpret_cast<const volatile uintptr_t*>(pool + 0x18ULL);
    if (entries <= 0x10000ULL || cap == 0 || cap > 4000000u) {
        return -1;
    }
    int32_t live = 0;
    const auto* base = reinterpret_cast<const uint8_t*>(entries);
    for (uint32_t i = 0; i < cap; ++i) {
        const uintptr_t ptr = *reinterpret_cast<const uintptr_t*>(base + static_cast<size_t>(i) * 16u + 8u);
        if (ptr != 0) {
            ++live;
        }
    }
    return live;
}

static inline void snapshot_gamestate_on_main(uintptr_t gs, bool scan_planet_pool) {
    if (gs <= 0x10000ULL) {
        return;
    }
    g_last_gamestate_ptr = gs;

    GalaxyEntitySnapshot snap = g_galaxy_snapshot;
    auto read_nonneg = [](uintptr_t base_ptr, uintptr_t off) -> int32_t {
        int32_t v = *reinterpret_cast<const volatile int32_t*>(base_ptr + off);
        return v >= 0 ? v : -1;
    };

    if (g_cfg.target_build == StellarisTarget::V314_B9C5) {
        snap.date_ticks = *reinterpret_cast<const volatile int32_t*>(gs + kV314GameStateDateTicks);
        decode_stellaris_date(snap.date_ticks, &snap.game_year, &snap.game_month, &snap.game_day);

        snap.fleets     = read_nonneg(gs, kV314GameStateFleets);
        snap.ships      = read_nonneg(gs, kV314GameStateShips);
        snap.countries  = read_nonneg(gs, kV314GameStateCountries);
        snap.systems    = read_nonneg(gs, kV314GameStateSystems);
        snap.colonies   = read_nonneg(gs, kV314GameStateColonies);
        snap.pop_groups = read_nonneg(gs, kV314GameStatePops);
        const uintptr_t impl = *reinterpret_cast<const volatile uintptr_t*>(gs + kV314GameStateImpl);
        snap.combats    = (impl > 0x10000ULL) ? read_nonneg(impl, kV314ImplCombats) : -1;
    } else if (g_cfg.target_build == StellarisTarget::V462_9281) {
        snap.date_ticks = *reinterpret_cast<const volatile int32_t*>(gs + kGameStateDateTicks);
        decode_stellaris_date(snap.date_ticks, &snap.game_year, &snap.game_month, &snap.game_day);

        snap.fleets     = read_nonneg(gs, kGameStateFleets);
        snap.ships      = read_nonneg(gs, kGameStateShips);
        snap.countries  = read_nonneg(gs, kGameStateCountries);
        snap.systems    = read_nonneg(gs, kGameStateSystems);
        snap.colonies   = read_nonneg(gs, kGameStateColonies);
        snap.pop_groups = read_nonneg(gs, kGameStatePopGroups);
        snap.combats    = read_nonneg(gs, kGameStateCombats);
    } else {
        return;
    }

    if (scan_planet_pool) {
        int32_t p = count_planet_pool_active();
        if (p >= 0) {
            snap.planets = p;
        }
    }

    snap.valid = true;
    g_galaxy_snapshot = snap;
}

static BOOL WINAPI hk_ShowWindow(HWND hwnd, int nCmdShow) {
    switch (nCmdShow) {
        case SW_SHOWNORMAL:
        case SW_SHOWMINIMIZED:
        case SW_SHOWMAXIMIZED:
        case SW_SHOWNOACTIVATE:
        case SW_SHOW:
        case SW_SHOWNA:
        case SW_RESTORE:
        case SW_SHOWDEFAULT:
            nCmdShow = SW_SHOWMINNOACTIVE;
            break;
        default:
            break;
    }
    return g_orig_ShowWindow ? g_orig_ShowWindow(hwnd, nCmdShow) : ShowWindow(hwnd, nCmdShow);
}

static BOOL WINAPI hk_SetForegroundWindow(HWND /*hwnd*/) { return TRUE; }
static HWND WINAPI hk_SetActiveWindow(HWND /*hwnd*/) { return nullptr; }
static BOOL WINAPI hk_FlashWindowEx(PFLASHWINFO /*pfwi*/) { return FALSE; }

static BOOL WINAPI hk_SetWindowPos(HWND hWnd, HWND hWndInsertAfter, int X, int Y, int cx, int cy, UINT uFlags) {
    uFlags |= SWP_NOACTIVATE;
    if (hWndInsertAfter == HWND_TOP || hWndInsertAfter == HWND_TOPMOST) {
        uFlags |= SWP_NOZORDER;
    }
    return g_orig_SetWindowPos ? g_orig_SetWindowPos(hWnd, hWndInsertAfter, X, Y, cx, cy, uFlags)
                               : SetWindowPos(hWnd, hWndInsertAfter, X, Y, cx, cy, uFlags);
}

static DWORD WINAPI flush_thread_proc(LPVOID /*param*/) {
    while (InterlockedCompareExchange(&g_stop_flush_thread, 0, 0) == 0) {
        for (int i = 0; i < 50; ++i) {
            if (InterlockedCompareExchange(&g_stop_flush_thread, 0, 0) != 0) {
                return 0;
            }
            Sleep(100);
        }
        probe_flush_json("periodic", true);
    }
    return 0;
}

struct JsonWriter {
    char*  buf = nullptr;
    size_t cap = 0;
    size_t len = 0;

    void appendf(const char* fmt, ...) {
        if (len + 1 >= cap) return;
        va_list ap;
        va_start(ap, fmt);
        int n = std::vsnprintf(buf + len, cap - len, fmt, ap);
        va_end(ap);
        if (n > 0) {
            size_t adv = static_cast<size_t>(n);
            if (len + adv >= cap) {
                len = cap - 1;
            } else {
                len += adv;
            }
        }
    }

    void append_escaped_str(const char* s) {
        appendf("\"");
        if (s) {
            for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p; ++p) {
                if (*p == '"')       appendf("\\\"");
                else if (*p == '\\') appendf("\\\\");
                else if (*p == '\n') appendf("\\n");
                else if (*p == '\r') appendf("\\r");
                else if (*p == '\t') appendf("\\t");
                else if (*p >= 0x20) appendf("%c", static_cast<char>(*p));
            }
        }
        appendf("\"");
    }
};

static bool write_file_atomic_win32(const wchar_t* dest_path, const void* data, size_t len) {
    if (!dest_path || dest_path[0] == L'\0') {
        return false;
    }

    wchar_t tmp_path[MAX_PATH + 16] = {};
    _snwprintf_s(tmp_path, _TRUNCATE, L"%s.tmp", dest_path);

    HANDLE h = CreateFileW(tmp_path, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(dest_path, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            return false;
        }
        DWORD written = 0;
        BOOL ok = WriteFile(h, data, static_cast<DWORD>(len), &written, nullptr);
        CloseHandle(h);
        return ok && written == static_cast<DWORD>(len);
    }

    DWORD written = 0;
    BOOL ok = WriteFile(h, data, static_cast<DWORD>(len), &written, nullptr);
    CloseHandle(h);

    if (!ok || written != static_cast<DWORD>(len)) {
        DeleteFileW(tmp_path);
        return false;
    }

    if (!MoveFileExW(tmp_path, dest_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        HANDLE h2 = CreateFileW(dest_path, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h2 != INVALID_HANDLE_VALUE) {
            DWORD w2 = 0;
            WriteFile(h2, data, static_cast<DWORD>(len), &w2, nullptr);
            CloseHandle(h2);
        }
        DeleteFileW(tmp_path);
    }
    return true;
}

} // namespace

bool probe_core_init(const ProbeConfig& cfg) {
    g_cfg = cfg;
    if (!cfg.is_stellaris_exe || cfg.target_build == StellarisTarget::V314_B9C5) {
        g_main_tid = GetCurrentThreadId();
    } else {
        g_main_tid = 0;
    }

    InterlockedExchange(&g_bench_completed, 0);
    InterlockedExchange(&g_final_flushed, 0);
    InterlockedExchange(&g_perf_window_active, cfg.only_perf_run ? 0 : 1);
    g_prev_perf_active      = 0;
    g_perf_window_start_qpc = 0;
    g_perf_window_end_qpc   = 0;
    g_last_gamestate_ptr    = 0;
    g_galaxy_snapshot       = GalaxyEntitySnapshot{};

    LARGE_INTEGER freq = {}, now = {};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    g_qpc_freq = freq.QuadPart > 0 ? freq.QuadPart : 10000000LL;
    g_init_qpc = now.QuadPart;

    g_topo = query_cpu_topology();

    if (g_tls_idx == TLS_OUT_OF_INDEXES) {
        g_tls_idx = TlsAlloc();
    }
    g_fast_teb_tls = false;
    if (g_tls_idx != TLS_OUT_OF_INDEXES && g_tls_idx < 64) {
        constexpr uintptr_t kSentinel = 0x5A5A12345678A5A5ULL;
        void* prev_val = TlsGetValue(g_tls_idx);
        if (TlsSetValue(g_tls_idx, reinterpret_cast<void*>(kSentinel))) {
            uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_tls_idx * 8));
            TlsSetValue(g_tls_idx, prev_val);
            if (check == kSentinel) {
                g_fast_teb_tls = true;
            }
        }
    }

    if (g_cfg.log_path[0] != L'\0') {
        HANDLE h = CreateFileW(g_cfg.log_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
    }

    probe_logf("stellaris_mt %s initialized (pid=%lu, exe_base=0x%llx, is_stellaris=%d, target=%s, qpc_freq=%lld, tls_idx=%lu, fast_teb=%d, only_perf_run=%d, skip_inner=%d)",
               kMtsPluginVersion,
               GetCurrentProcessId(),
               static_cast<unsigned long long>(g_cfg.exe_base),
               g_cfg.is_stellaris_exe ? 1 : 0,
               stellaris_target_name(g_cfg.target_build),
               static_cast<long long>(g_qpc_freq),
               static_cast<unsigned long>(g_tls_idx),
               g_fast_teb_tls ? 1 : 0,
               g_cfg.only_perf_run ? 1 : 0,
               g_cfg.skip_inner_hooks ? 1 : 0);
    probe_logf("CPU: %s (vendor=%s amd=%d) | physical=%u logical=%u l3_groups=%u cores_per_ccd=%u asym=%d vcache_mask=0x%llx other_mask=0x%llx",
               g_topo.cpu_brand,
               g_topo.cpu_vendor,
               g_topo.is_amd_cpu ? 1 : 0,
               g_topo.physical_cores,
               g_topo.logical_processors,
               g_topo.l3_group_count,
               g_topo.cores_per_ccd,
               g_topo.is_asymmetric_vcache ? 1 : 0,
               static_cast<unsigned long long>(g_topo.vcache_ccd_mask),
               static_cast<unsigned long long>(g_topo.other_ccd_mask));

    return g_tls_idx != TLS_OUT_OF_INDEXES;
}

const CpuTopologyInfo& probe_get_topology() {
    return g_topo;
}

void probe_set_opt_modules_json_cb(OptModulesJsonCallback cb) {
    g_opt_modules_json_cb = cb;
}

void probe_logf(const char* fmt, ...) {
    if (g_cfg.log_path[0] == L'\0') {
        return;
    }

    char msg[8192];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    double elapsed_ms = static_cast<double>(read_qpc() - static_cast<uint64_t>(g_init_qpc)) * 1000.0 /
                        static_cast<double>(g_qpc_freq);

    char line[8320];
    int n = std::snprintf(line, sizeof(line), "[%9.2f ms][tid=%5lu] %s\r\n",
                          elapsed_ms, GetCurrentThreadId(), msg);
    if (n <= 0) return;

    AcquireSRWLockExclusive(&g_log_lock);
    HANDLE h = CreateFileW(g_cfg.log_path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h, line, static_cast<DWORD>(std::min<int>(n, static_cast<int>(sizeof(line) - 1))), &written, nullptr);
        CloseHandle(h);
    }
    ReleaseSRWLockExclusive(&g_log_lock);
}

int probe_register_and_install_hook(
    const char*    name,
    uint32_t       rva,
    uintptr_t      target_addr,
    uint32_t       flags,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookStatus*    out_status)
{
    if (g_hook_count >= kMaxHooks) {
        if (out_status) *out_status = HookStatus::PoolExhausted;
        return -1;
    }

    const uint32_t id = g_hook_count++;
    HookEntry& e = g_hooks[id];
    e = HookEntry{};
    strncpy_s(e.name, sizeof(e.name), name ? name : "unnamed", _TRUNCATE);
    e.rva        = rva;
    e.flags      = flags;
    e.registered = true;

    if (g_cfg.skip_inner_hooks && (flags & kHookFlagInner)) {
        e.record.target_addr = target_addr;
        e.record.hook_id     = id;
        e.record.installed   = false;
        e.record.status      = HookStatus::SkippedInner;
        ++g_hooks_skipped;
        if (out_status) *out_status = HookStatus::SkippedInner;
        probe_logf("HOOK SKIP [%2u] %-30s RVA=0x%08x reason=skipped_inner_hook",
                   id, e.name, rva);
        return static_cast<int>(id);
    }

    // Never double-hook an address already detoured by an optimization module!
    if (mts_is_target_detoured(target_addr)) {
        e.record.target_addr = target_addr;
        e.record.hook_id     = id;
        e.record.installed   = false;
        e.record.status      = HookStatus::AlreadyHooked;
        ++g_hooks_skipped;
        if (out_status) *out_status = HookStatus::AlreadyHooked;
        probe_logf("HOOK SKIP [%2u] %-30s RVA=0x%08x reason=already_hooked_by_opt_module",
                   id, e.name, rva);
        return static_cast<int>(id);
    }

    HookStatus st = hook_install_timing(
        target_addr,
        id,
        reinterpret_cast<uintptr_t>(&probe_enter_thunk),
        expected_sig,
        expected_sig_len,
        &e.record);

    if (out_status) {
        *out_status = st;
    }

    if (st == HookStatus::Ok) {
        ++g_hooks_installed;
        probe_logf("HOOK OK   [%2u] %-30s RVA=0x%08x target=0x%llx tramp=0x%llx stolen=%uB (%s)",
                   id, e.name, rva,
                   static_cast<unsigned long long>(target_addr),
                   static_cast<unsigned long long>(e.record.trampoline_addr),
                   e.record.stolen_len,
                   e.record.used_14byte_jmp ? "14B-abs" : "5B-rel32");
    } else {
        ++g_hooks_skipped;
        probe_logf("HOOK SKIP [%2u] %-30s RVA=0x%08x reason=%s",
                   id, e.name, rva, hook_status_str(st));
    }

    return static_cast<int>(id);
}

void probe_install_bg_silent_guards(HMODULE exe_module) {
    if (!exe_module) return;
    bool sw  = iat_patch(exe_module, "USER32.dll", "ShowWindow",          reinterpret_cast<void*>(&hk_ShowWindow),          reinterpret_cast<void**>(&g_orig_ShowWindow));
    bool sfw = iat_patch(exe_module, "USER32.dll", "SetForegroundWindow", reinterpret_cast<void*>(&hk_SetForegroundWindow), reinterpret_cast<void**>(&g_orig_SetForegroundWindow));
    bool saw = iat_patch(exe_module, "USER32.dll", "SetActiveWindow",     reinterpret_cast<void*>(&hk_SetActiveWindow),     reinterpret_cast<void**>(&g_orig_SetActiveWindow));
    bool fwe = iat_patch(exe_module, "USER32.dll", "FlashWindowEx",       reinterpret_cast<void*>(&hk_FlashWindowEx),       reinterpret_cast<void**>(&g_orig_FlashWindowEx));
    bool swp = iat_patch(exe_module, "USER32.dll", "SetWindowPos",        reinterpret_cast<void*>(&hk_SetWindowPos),        reinterpret_cast<void**>(&g_orig_SetWindowPos));
    probe_logf("MTS_BG_SILENT IAT guards: ShowWindow=%d SetForegroundWindow=%d SetActiveWindow=%d FlashWindowEx=%d SetWindowPos=%d",
               sw ? 1 : 0, sfw ? 1 : 0, saw ? 1 : 0, fwe ? 1 : 0, swp ? 1 : 0);
}

void probe_start_flush_thread() {
    if (g_cfg.out_json_path[0] == L'\0' || g_flush_thread != nullptr) {
        return;
    }
    InterlockedExchange(&g_stop_flush_thread, 0);
    g_flush_thread = CreateThread(nullptr, 0, &flush_thread_proc, nullptr, 0, nullptr);
}

bool probe_get_hook_stats(uint32_t hook_id, HookRuntimeStats* out_stats) {
    if (hook_id >= g_hook_count || !out_stats) {
        return false;
    }
    HookRuntimeStats agg{};
    const uint32_t nthreads = std::min<uint32_t>(
        static_cast<uint32_t>(InterlockedCompareExchange(&g_thread_slot_count, 0, 0)),
        kMaxThreads);

    for (uint32_t t = 0; t < nthreads; ++t) {
        const auto& h = g_thread_slots[t].hooks[hook_id];
        agg.main_thread_calls   += h.main_calls;
        agg.main_thread_qpc     += h.main_qpc;
        agg.worker_thread_calls += h.worker_calls;
        agg.worker_thread_qpc   += h.worker_qpc;
        if (h.main_max_qpc > agg.max_qpc)   agg.max_qpc = h.main_max_qpc;
        if (h.worker_max_qpc > agg.max_qpc) agg.max_qpc = h.worker_max_qpc;
    }
    agg.calls     = agg.main_thread_calls + agg.worker_thread_calls;
    agg.total_qpc = agg.main_thread_qpc + agg.worker_thread_qpc;
    *out_stats = agg;
    return true;
}

void probe_get_submit_counts(uint64_t* out_main, uint64_t* out_worker_nested) {
    uint64_t m = 0, w = 0;
    const uint32_t nthreads = std::min<uint32_t>(
        static_cast<uint32_t>(InterlockedCompareExchange(&g_thread_slot_count, 0, 0)),
        kMaxThreads);
    for (uint32_t t = 0; t < nthreads; ++t) {
        m += g_thread_slots[t].submit_main_count;
        w += g_thread_slots[t].submit_worker_nested_count;
    }
    if (out_main) *out_main = m;
    if (out_worker_nested) *out_worker_nested = w;
}

GalaxyEntitySnapshot probe_get_galaxy_snapshot() {
    return g_galaxy_snapshot;
}

bool probe_is_perf_window_active() {
    return InterlockedCompareExchange(&g_perf_window_active, 0, 0) != 0;
}

bool probe_flush_json(const char* reason, bool allow_lock) {
    if (g_cfg.out_json_path[0] == L'\0') {
        return false;
    }

    if (allow_lock) {
        AcquireSRWLockExclusive(&g_io_lock);
    }

    const uint64_t now_qpc   = read_qpc();
    const double   qpc_to_ms = 1000.0 / static_cast<double>(g_qpc_freq);
    const double   uptime_ms = static_cast<double>(now_qpc - static_cast<uint64_t>(g_init_qpc)) * qpc_to_ms;

    double perf_window_ms = 0.0;
    const int64_t pw_start = g_perf_window_start_qpc;
    const int64_t pw_end   = g_perf_window_end_qpc;
    if (pw_start > 0) {
        const uint64_t end_ref = (pw_end >= pw_start) ? static_cast<uint64_t>(pw_end) : now_qpc;
        if (end_ref >= static_cast<uint64_t>(pw_start)) {
            perf_window_ms = static_cast<double>(end_ref - static_cast<uint64_t>(pw_start)) * qpc_to_ms;
        }
    }

    const uint32_t nthreads = std::min<uint32_t>(
        static_cast<uint32_t>(InterlockedCompareExchange(&g_thread_slot_count, 0, 0)),
        kMaxThreads);

    uint64_t total_overflows = 0;
    uint64_t total_stale     = 0;
    uint64_t submit_main     = 0;
    uint64_t submit_worker   = 0;
    for (uint32_t t = 0; t < nthreads; ++t) {
        total_overflows += g_thread_slots[t].shadow_overflows;
        total_stale     += g_thread_slots[t].stale_unwinds;
        submit_main     += g_thread_slots[t].submit_main_count;
        submit_worker   += g_thread_slots[t].submit_worker_nested_count;
    }

    StellarisPoolInfo pool{};
    if (g_cfg.is_stellaris_exe) {
        if (g_cfg.target_build == StellarisTarget::V314_B9C5) {
            pool = query_stellaris_pool_v314(g_cfg.exe_base);
        } else if (g_cfg.target_build == StellarisTarget::V462_9281) {
            pool = query_stellaris_pool(g_cfg.exe_base);
        }
    }
    GalaxyEntitySnapshot gs   = g_galaxy_snapshot;

    char date_str[32] = "0000.00.00";
    if (gs.valid) {
        std::snprintf(date_str, sizeof(date_str), "%04d.%02d.%02d", gs.game_year, gs.game_month, gs.game_day);
    }

    JsonWriter w{g_json_buf, sizeof(g_json_buf), 0};
    w.appendf("{\n");
    w.appendf("  \"schema_version\": 3,\n");
    w.appendf("  \"dll\": \"stellaris_mt\",\n");
    w.appendf("  \"target_build\": ");
    w.append_escaped_str(stellaris_target_name(g_cfg.target_build));
    w.appendf(",\n");
    w.appendf("  \"pid\": %lu,\n", GetCurrentProcessId());
    w.appendf("  \"exe_base\": \"0x%016llx\",\n", static_cast<unsigned long long>(g_cfg.exe_base));
    w.appendf("  \"qpc_frequency_hz\": %lld,\n", static_cast<long long>(g_qpc_freq));
    w.appendf("  \"uptime_ms\": %.3f,\n", uptime_ms);
    w.appendf("  \"perf_window_ms\": %.3f,\n", perf_window_ms);
    w.appendf("  \"flush_reason\": \"%s\",\n", reason ? reason : "unknown");
    w.appendf("  \"bench_completed\": %s,\n", InterlockedCompareExchange(&g_bench_completed, 0, 0) ? "true" : "false");
    w.appendf("  \"perf_window_active\": %s,\n", InterlockedCompareExchange(&g_perf_window_active, 0, 0) ? "true" : "false");
    w.appendf("  \"bg_silent_enabled\": %s,\n", g_cfg.bg_silent ? "true" : "false");
    w.appendf("  \"stop_after_bench_enabled\": %s,\n", g_cfg.stop_after_bench ? "true" : "false");
    w.appendf("  \"only_perf_run_enabled\": %s,\n", g_cfg.only_perf_run ? "true" : "false");
    w.appendf("  \"skip_inner_hooks_enabled\": %s,\n", g_cfg.skip_inner_hooks ? "true" : "false");
    w.appendf("  \"hooks_requested\": %u,\n", g_hook_count);
    w.appendf("  \"hooks_installed\": %u,\n", g_hooks_installed);
    w.appendf("  \"hooks_skipped\": %u,\n", g_hooks_skipped);
    w.appendf("  \"active_thread_slots\": %u,\n", nthreads);
    w.appendf("  \"shadow_stack_overflows\": %llu,\n", static_cast<unsigned long long>(total_overflows));
    w.appendf("  \"shadow_stack_stale_unwinds\": %llu,\n", static_cast<unsigned long long>(total_stale));

    // Stage 3A optimization module telemetry
    w.appendf("  \"opt_modules\": ");
    if (g_opt_modules_json_cb) {
        size_t before = w.len;
        g_opt_modules_json_cb(w.buf, w.cap, &w.len);
        if (w.len == before) {
            w.appendf("{}");
        }
    } else {
        w.appendf("{}");
    }
    w.appendf(",\n");

    // Verified live galaxy entity counts snapshot
    w.appendf("  \"galaxy_entities\": {\n");
    w.appendf("    \"valid\": %s,\n", gs.valid ? "true" : "false");
    w.appendf("    \"gamestate_ptr\": \"0x%016llx\",\n", static_cast<unsigned long long>(g_last_gamestate_ptr));
    w.appendf("    \"date_ticks\": %d,\n", gs.date_ticks);
    w.appendf("    \"game_year\": %d,\n", gs.game_year);
    w.appendf("    \"game_date\": \"%s\",\n", date_str);
    w.appendf("    \"systems\": %d,\n", gs.systems);
    w.appendf("    \"countries\": %d,\n", gs.countries);
    w.appendf("    \"planets\": %d,\n", gs.planets);
    w.appendf("    \"colonies\": %d,\n", gs.colonies);
    w.appendf("    \"pop_groups\": %d,\n", gs.pop_groups);
    w.appendf("    \"fleets\": %d,\n", gs.fleets);
    w.appendf("    \"ships\": %d,\n", gs.ships);
    w.appendf("    \"combats\": %d\n", gs.combats);
    w.appendf("  },\n");

    // Host CPU topology + Stellaris CPdxTaskPool telemetry
    w.appendf("  \"topology\": {\n");
    w.appendf("    \"cpu_brand\": ");
    w.append_escaped_str(g_topo.cpu_brand);
    w.appendf(",\n");
    w.appendf("    \"cpu_vendor\": ");
    w.append_escaped_str(g_topo.cpu_vendor);
    w.appendf(",\n");
    w.appendf("    \"is_amd_cpu\": %s,\n", g_topo.is_amd_cpu ? "true" : "false");
    w.appendf("    \"physical_cores\": %u,\n", g_topo.physical_cores);
    w.appendf("    \"logical_processors\": %u,\n", g_topo.logical_processors);
    w.appendf("    \"cores_per_ccd\": %u,\n", g_topo.cores_per_ccd);
    w.appendf("    \"l3_group_count\": %u,\n", g_topo.l3_group_count);
    w.appendf("    \"is_asymmetric_vcache\": %s,\n", g_topo.is_asymmetric_vcache ? "true" : "false");
    w.appendf("    \"vcache_ccd_mask\": \"0x%llx\",\n", static_cast<unsigned long long>(g_topo.vcache_ccd_mask));
    w.appendf("    \"other_ccd_mask\": \"0x%llx\",\n", static_cast<unsigned long long>(g_topo.other_ccd_mask));
    w.appendf("    \"l3_groups\": [\n");
    for (uint32_t i = 0; i < g_topo.l3_group_count; ++i) {
        const auto& lg = g_topo.l3_groups[i];
        w.appendf("      {\"group_index\": %u, \"processor_group\": %u, \"l3_size_bytes\": %llu, \"l3_size_mb\": %.2f, \"physical_cores\": %u, \"logical_count\": %u, \"logical_mask\": \"0x%llx\"}%s\n",
                  lg.group_index,
                  static_cast<unsigned>(lg.processor_group),
                  static_cast<unsigned long long>(lg.l3_size_bytes),
                  static_cast<double>(lg.l3_size_bytes) / (1024.0 * 1024.0),
                  lg.physical_cores,
                  lg.logical_count,
                  static_cast<unsigned long long>(lg.logical_mask),
                  (i + 1 < g_topo.l3_group_count) ? "," : "");
    }
    w.appendf("    ],\n");
    w.appendf("    \"stellaris_pool_initialized\": %s,\n", pool.pool_initialized ? "true" : "false");
    w.appendf("    \"stellaris_enable_task_threads\": %s,\n", pool.enable_task_threads ? "true" : "false");
    w.appendf("    \"stellaris_pool_abovenormal_workers\": %d,\n", pool.abovenormal_workers);
    w.appendf("    \"stellaris_pool_normal_workers\": %d,\n", pool.normal_workers);
    w.appendf("    \"stellaris_pool_belownormal_workers\": %d,\n", pool.belownormal_workers);
    w.appendf("    \"stellaris_parallelfor_participants\": %d\n", pool.parallelfor_participants);
    w.appendf("  },\n");

    w.appendf("  \"submit_batch_task\": {\n");
    w.appendf("    \"main_submits\": %llu,\n", static_cast<unsigned long long>(submit_main));
    w.appendf("    \"worker_nested_submits\": %llu\n", static_cast<unsigned long long>(submit_worker));
    w.appendf("  },\n");

    w.appendf("  \"hooks\": [\n");
    for (uint32_t i = 0; i < g_hook_count; ++i) {
        const HookEntry& e = g_hooks[i];
        HookRuntimeStats st{};
        probe_get_hook_stats(i, &st);

        const double total_ms  = static_cast<double>(st.total_qpc) * qpc_to_ms;
        const double avg_ms    = st.calls > 0 ? (total_ms / static_cast<double>(st.calls)) : 0.0;
        const double max_ms    = static_cast<double>(st.max_qpc) * qpc_to_ms;
        const double main_ms   = static_cast<double>(st.main_thread_qpc) * qpc_to_ms;
        const double worker_ms = static_cast<double>(st.worker_thread_qpc) * qpc_to_ms;

        w.appendf("    {\n");
        w.appendf("      \"name\": ");
        w.append_escaped_str(e.name);
        w.appendf(",\n");
        w.appendf("      \"rva\": \"0x%08x\",\n", e.rva);
        w.appendf("      \"installed\": %s,\n", e.record.installed ? "true" : "false");
        w.appendf("      \"status\": \"%s\",\n", hook_status_str(e.record.status));
        w.appendf("      \"stolen_bytes\": %u,\n", e.record.stolen_len);
        w.appendf("      \"calls\": %llu,\n", static_cast<unsigned long long>(st.calls));
        w.appendf("      \"total_ms\": %.4f,\n", total_ms);
        w.appendf("      \"avg_ms\": %.6f,\n", avg_ms);
        w.appendf("      \"max_ms\": %.4f,\n", max_ms);
        w.appendf("      \"main_thread_calls\": %llu,\n", static_cast<unsigned long long>(st.main_thread_calls));
        w.appendf("      \"main_thread_ms\": %.4f,\n", main_ms);
        w.appendf("      \"worker_thread_calls\": %llu,\n", static_cast<unsigned long long>(st.worker_thread_calls));
        if (e.flags & kHookFlagSubmitBatchTask) {
            w.appendf("      \"worker_thread_ms\": %.4f,\n", worker_ms);
            w.appendf("      \"main_submits\": %llu,\n", static_cast<unsigned long long>(submit_main));
            w.appendf("      \"worker_nested_submits\": %llu\n", static_cast<unsigned long long>(submit_worker));
        } else {
            w.appendf("      \"worker_thread_ms\": %.4f\n", worker_ms);
        }
        w.appendf("    }%s\n", (i + 1 < g_hook_count) ? "," : "");
    }
    w.appendf("  ]\n");
    w.appendf("}\n");

    bool ok = write_file_atomic_win32(g_cfg.out_json_path, w.buf, w.len);

    if (allow_lock) {
        ReleaseSRWLockExclusive(&g_io_lock);
    }
    return ok;
}

void probe_core_shutdown(bool process_terminating) {
    InterlockedExchange(&g_stop_flush_thread, 1);

    if (!process_terminating && g_flush_thread != nullptr) {
        WaitForSingleObject(g_flush_thread, 2000);
        CloseHandle(g_flush_thread);
        g_flush_thread = nullptr;
    }

    if (InterlockedCompareExchange(&g_final_flushed, 1, 0) == 0) {
        probe_flush_json("detach", !process_terminating);
        if (!process_terminating) {
            probe_logf("stellaris_mt shutdown complete (dynamic unload)");
        }
    }

    if (!process_terminating) {
        for (uint32_t i = 0; i < g_hook_count; ++i) {
            if (g_hooks[i].record.installed) {
                hook_uninstall(&g_hooks[i].record);
            }
        }
        if (g_tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_tls_idx);
            g_tls_idx = TLS_OUT_OF_INDEXES;
        }
    }
}

void probe_reset_stats() {
    const uint32_t nthreads = std::min<uint32_t>(
        static_cast<uint32_t>(InterlockedCompareExchange(&g_thread_slot_count, 0, 0)),
        kMaxThreads);
    for (uint32_t t = 0; t < nthreads; ++t) {
        std::memset(g_thread_slots[t].hooks, 0, sizeof(g_thread_slots[t].hooks));
        g_thread_slots[t].submit_main_count          = 0;
        g_thread_slots[t].submit_worker_nested_count = 0;
        g_thread_slots[t].shadow_overflows           = 0;
        g_thread_slots[t].stale_unwinds              = 0;
    }
    InterlockedExchange(&g_bench_completed, 0);
}

void probe_test_clear_all() {
    for (uint32_t i = 0; i < g_hook_count; ++i) {
        if (g_hooks[i].record.installed) {
            hook_uninstall(&g_hooks[i].record);
        }
        g_hooks[i] = HookEntry{};
    }
    g_hook_count      = 0;
    g_hooks_installed = 0;
    g_hooks_skipped   = 0;
    probe_reset_stats();
}

} // namespace mts

extern "C" uintptr_t probe_on_enter(
    uint32_t   hook_id,
    uintptr_t  orig_ret_addr,
    uintptr_t  orig_rcx,
    uintptr_t* ret_addr_slot)
{
    using namespace mts;

    if (hook_id >= g_hook_count) {
        return 0;
    }

    const HookEntry& e = g_hooks[hook_id];
    const uintptr_t tramp = e.record.trampoline_addr;

    if (g_cfg.only_perf_run && !(e.flags & kHookFlagAdvanceTick)) {
        if (g_perf_window_active == 0) {
            return tramp;
        }
    }

    const bool can_read_gs = (g_cfg.is_stellaris_exe || g_cfg.allow_gamestate_read) &&
                             (g_cfg.target_build != StellarisTarget::Unsupported);
    const uintptr_t perf_off = query_perf_active_offset();

    uint8_t was_perf_active = 0;
    if (e.flags & kHookFlagAdvanceTick) {
        if (can_read_gs && orig_rcx > 0x10000ULL) {
            g_last_gamestate_ptr = orig_rcx;
            was_perf_active = *reinterpret_cast<const volatile uint8_t*>(orig_rcx + perf_off);

            if (g_cfg.only_perf_run) {
                if (was_perf_active != 0 && g_prev_perf_active == 0) {
                    probe_reset_stats();
                    g_prev_perf_active      = 1;
                    g_perf_window_start_qpc = static_cast<int64_t>(read_qpc());
                    g_perf_window_end_qpc   = 0;
                    snapshot_gamestate_on_main(orig_rcx, true);
                    InterlockedExchange(&g_perf_window_active, 1);
                    DWORD gle = GetLastError();
                    probe_logf("Perf-run window OPENED (CGameState+0x%llx 0->1): all counters reset",
                               static_cast<unsigned long long>(perf_off));
                    SetLastError(gle);
                } else if (was_perf_active == 0) {
                    if (g_prev_perf_active != 0) {
                        g_prev_perf_active = 0;
                        InterlockedExchange(&g_perf_window_active, 0);
                    }
                    if (!g_galaxy_snapshot.valid) {
                        snapshot_gamestate_on_main(orig_rcx, true);
                    }
                    return tramp;
                }
            } else if (!g_galaxy_snapshot.valid) {
                snapshot_gamestate_on_main(orig_rcx, true);
            }
        } else if (g_cfg.only_perf_run && g_perf_window_active == 0) {
            return tramp;
        }
    }

    ThreadSlot* slot = get_or_alloc_thread_slot();
    if (!slot) {
        return tramp;
    }

    const uintptr_t entry_rsp = reinterpret_cast<uintptr_t>(ret_addr_slot);
    const uintptr_t exit_thunk_addr = reinterpret_cast<uintptr_t>(&probe_exit_thunk);

    while (slot->shadow_depth > 0) {
        const ShadowFrame& top = slot->shadow_stack[slot->shadow_depth - 1];
        if (entry_rsp > top.entry_rsp ||
            (entry_rsp == top.entry_rsp && orig_ret_addr != exit_thunk_addr)) {
            --slot->shadow_depth;
            ++slot->stale_unwinds;
        } else {
            break;
        }
    }

    const bool is_worker = is_current_thread_worker();

    if (e.flags & kHookFlagAdvanceTick) {
        g_main_tid = slot->tid;
        const DWORD saved_gle = GetLastError();
        mts_poll_periodic_maint();
        SetLastError(saved_gle);
    } else if (e.flags & kHookFlagSubmitBatchTask) {
        if (is_worker) {
            ++slot->submit_worker_nested_count;
        } else {
            ++slot->submit_main_count;
        }
    }

    if (slot->shadow_depth < kMaxShadowDepth) {
        ShadowFrame& f = slot->shadow_stack[slot->shadow_depth++];
        f.orig_ret_addr   = orig_ret_addr;
        f.entry_rsp       = entry_rsp;
        f.arg1_rcx        = orig_rcx;
        f.start_qpc       = read_qpc();
        f.hook_id         = hook_id;
        f.was_perf_active = was_perf_active;
        f.is_worker_call  = is_worker ? 1 : 0;

        *ret_addr_slot = exit_thunk_addr;
    } else {
        ++slot->shadow_overflows;
    }

    return tramp;
}

extern "C" uintptr_t probe_on_exit(uintptr_t entry_rsp) {
    using namespace mts;

    const uint64_t end_qpc = read_qpc();
    ThreadSlot* slot = get_thread_slot_fast();
    if (!slot || slot->shadow_depth == 0) {
        return 0;
    }

    while (slot->shadow_depth > 1 && slot->shadow_stack[slot->shadow_depth - 1].entry_rsp < entry_rsp) {
        --slot->shadow_depth;
        ++slot->stale_unwinds;
    }

    const ShadowFrame f = slot->shadow_stack[--slot->shadow_depth];
    const uint64_t delta_qpc = (end_qpc >= f.start_qpc) ? (end_qpc - f.start_qpc) : 0;

    if (f.hook_id < g_hook_count) {
        auto& h = slot->hooks[f.hook_id];
        if (f.is_worker_call) {
            ++h.worker_calls;
            h.worker_qpc += delta_qpc;
            if (delta_qpc > h.worker_max_qpc) h.worker_max_qpc = delta_qpc;
        } else {
            ++h.main_calls;
            h.main_qpc += delta_qpc;
            if (delta_qpc > h.main_max_qpc) h.main_max_qpc = delta_qpc;
        }

        const uint32_t flags = g_hooks[f.hook_id].flags;
        const bool can_read_gs = (g_cfg.is_stellaris_exe || g_cfg.allow_gamestate_read) &&
                                 (g_cfg.target_build != StellarisTarget::Unsupported);
        const uintptr_t perf_off = query_perf_active_offset();

        if (flags & kHookFlagMonthlyUpdate) {
            const int64_t min_interval = g_qpc_freq / 4;
            const int64_t last_qpc = g_last_monthly_flush_qpc;
            if (static_cast<int64_t>(end_qpc) - last_qpc >= min_interval) {
                g_last_monthly_flush_qpc = static_cast<int64_t>(end_qpc);
                if (can_read_gs && g_last_gamestate_ptr > 0x10000ULL) {
                    snapshot_gamestate_on_main(g_last_gamestate_ptr, true);
                }
                DWORD gle = GetLastError();
                probe_flush_json("monthly", true);
                SetLastError(gle);
            }
        } else if (flags & kHookFlagAdvanceTick) {
            if (can_read_gs && f.arg1_rcx > 0x10000ULL) {
                const uint8_t now_active = *reinterpret_cast<const volatile uint8_t*>(f.arg1_rcx + perf_off);
                const bool perf_just_finished = (f.was_perf_active != 0 && now_active == 0);

                snapshot_gamestate_on_main(f.arg1_rcx, perf_just_finished || g_galaxy_snapshot.planets < 0);

                if (perf_just_finished) {
                    DWORD gle = GetLastError();
                    g_perf_window_end_qpc = static_cast<int64_t>(end_qpc);
                    if (g_cfg.only_perf_run) {
                        g_prev_perf_active = 0;
                        InterlockedExchange(&g_perf_window_active, 0);
                    }
                    InterlockedExchange(&g_bench_completed, 1);
                    probe_logf("Benchmark completion detected: CGameState+0x%llx transitioned 1 -> 0 after AdvanceTick (year=%d, sys=%d, countries=%d, colonies=%d, pops=%d, fleets=%d, ships=%d)",
                               static_cast<unsigned long long>(perf_off),
                               g_galaxy_snapshot.game_year,
                               g_galaxy_snapshot.systems,
                               g_galaxy_snapshot.countries,
                               g_galaxy_snapshot.colonies,
                               g_galaxy_snapshot.pop_groups,
                               g_galaxy_snapshot.fleets,
                               g_galaxy_snapshot.ships);
                    probe_flush_json("bench_complete", true);
                    if (g_opt_modules_json_cb) {
                        char opt_buf[8000] = {};
                        size_t opt_pos = 0;
                        g_opt_modules_json_cb(opt_buf, sizeof(opt_buf), &opt_pos);
                        // Flatten newlines for clean single-line log summary
                        for (size_t k = 0; k < opt_pos; ++k) {
                            if (opt_buf[k] == '\n' || opt_buf[k] == '\r') opt_buf[k] = ' ';
                        }
                        probe_logf("OPT SUMMARY @ bench_complete: %s", opt_buf);
                    }
                    if (g_cfg.stop_after_bench) {
                        probe_logf("MTS_STOP_AFTER_BENCH=1 active: flushing final JSON and calling ExitProcess(0)");
                        InterlockedExchange(&g_final_flushed, 1);
                        Sleep(50);
                        ExitProcess(0);
                    }
                    SetLastError(gle);
                }
            }
        }
    }

    return f.orig_ret_addr;
}
