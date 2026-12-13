#include "mem_diag.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <tlhelp32.h>

namespace mts {

namespace {

// Binary-compatible layout of PROCESS_MEMORY_COUNTERS_EX resolved dynamically via
// KERNEL32.dll!K32GetProcessMemoryInfo so stellaris_mt.dll never imports PSAPI.dll.
struct MtsProcessMemoryCountersEx {
    DWORD  cb;
    DWORD  PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivateUsage;
};

using K32GetProcessMemoryInfoFn = BOOL(WINAPI*)(HANDLE, MtsProcessMemoryCountersEx*, DWORD);

static K32GetProcessMemoryInfoFn get_k32_proc_mem_fn() noexcept {
    static K32GetProcessMemoryInfoFn s_fn = nullptr;
    static volatile LONG s_inited = 0;
    if (InterlockedCompareExchange(&s_inited, 0, 0) == 2) {
        return s_fn;
    }
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    K32GetProcessMemoryInfoFn fn = k32
        ? reinterpret_cast<K32GetProcessMemoryInfoFn>(GetProcAddress(k32, "K32GetProcessMemoryInfo"))
        : nullptr;
    s_fn = fn;
    InterlockedExchange(&s_inited, 2);
    return fn;
}

static uint32_t count_current_process_threads() noexcept {
    const DWORD my_pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return 0;
    }
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    uint32_t count = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == my_pid) {
                ++count;
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return count;
}

static bool is_readable_protect(DWORD prot) noexcept {
    if ((prot & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
        return false;
    }
    const DWORD base = prot & 0xFFu;
    return base == PAGE_READONLY ||
           base == PAGE_READWRITE ||
           base == PAGE_WRITECOPY ||
           base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE ||
           base == PAGE_EXECUTE_WRITECOPY;
}

struct PrivateAllocAccum {
    uintptr_t base              = 0;
    uintptr_t first_commit_addr = 0;
    DWORD     first_commit_prot = 0;
    uint64_t  commit_bytes      = 0;
    uint64_t  reserve_bytes     = 0;
    bool      has_guard         = false;
    bool      has_rwx           = false;
};

// SEH-guarded probe of [addr+16 .. addr+23] in case a background thread concurrently
// MEM_DECOMMITs or releases a region immediately after VirtualQuery returns.
static __declspec(noinline) bool seh_read_header_words(
    uintptr_t addr,
    uint32_t* out_w16,
    uint32_t* out_w20) noexcept
{
    __try {
        const auto* hdr = reinterpret_cast<const uint8_t*>(addr);
        uint32_t w16 = 0;
        uint32_t w20 = 0;
        std::memcpy(&w16, hdr + 16, sizeof(w16));
        std::memcpy(&w20, hdr + 20, sizeof(w20));
        *out_w16 = w16;
        *out_w20 = w20;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static void classify_private_alloc(const PrivateAllocAccum& a, MemDiagSnapshot& out) noexcept {
    if (a.base == 0 || (a.commit_bytes == 0 && a.reserve_bytes == 0)) {
        return;
    }
    constexpr double   kInvMb   = 1.0 / (1024.0 * 1024.0);
    constexpr uint64_t k1Mb     = 1024ULL * 1024ULL;
    constexpr uint64_t k16Mb    = 16ULL * k1Mb;
    constexpr uint64_t k32Mb    = 32ULL * k1Mb;

    const uint64_t span = a.commit_bytes + a.reserve_bytes;
    const double   c_mb = static_cast<double>(a.commit_bytes) * kInvMb;
    const double   r_mb = static_cast<double>(a.reserve_bytes) * kInvMb;

    if (a.has_guard) {
        out.thread_stacks_commit_mb  += c_mb;
        out.thread_stacks_reserve_mb += r_mb;
        ++out.thread_stacks_count;
        return;
    }
    if (a.has_rwx) {
        out.rwx_slabs_commit_mb += c_mb;
        ++out.rwx_slabs_count;
        return;
    }

    bool is_mi_arena = false;
    bool is_nt_heap  = false;

    if (a.commit_bytes >= 64 * 1024 && a.first_commit_addr != 0 && is_readable_protect(a.first_commit_prot)) {
        uint32_t w16 = 0;
        uint32_t w20 = 0;
        if (seh_read_header_words(a.first_commit_addr, &w16, &w20)) {
            if (w16 == 0xFFEEFFEEu) {
                is_nt_heap = true;
            } else if ((a.base & (k32Mb - 1ULL)) == 0 &&
                       span >= k32Mb &&
                       (w20 == 6u || (span >= 256ULL * k1Mb))) {
                is_mi_arena = true;
            }
        }
    } else if ((a.base & (k32Mb - 1ULL)) == 0 && span >= 256ULL * k1Mb) {
        is_mi_arena = true;
    }

    if (is_mi_arena) {
        out.mimalloc_arenas_commit_mb  += c_mb;
        out.mimalloc_arenas_reserve_mb += r_mb;
        ++out.mimalloc_arenas_count;
    } else if (is_nt_heap) {
        out.nt_heap_segs_commit_mb += c_mb;
        ++out.nt_heap_segs_count;
    } else if (span >= k16Mb) {
        out.other_large_ge16m_commit_mb += c_mb;
    } else if (span >= k1Mb) {
        out.other_med_1_15m_commit_mb += c_mb;
    } else {
        out.other_small_lt1m_commit_mb += c_mb;
    }
}

// Runtime state for periodic logging & high-commit auto-guard
static HMODULE                g_dll_mod               = nullptr;
static MtLogFn                g_log_fn                = nullptr;
static MemDiagModuleSummaryFn g_mod_summary_fn        = nullptr;
static MemDiagPurgeFn         g_purge_fn              = nullptr;
static bool                   g_diag_enabled          = false;
static int64_t                g_diag_interval_ms      = 30000LL;
static volatile LONG64        g_last_periodic_log_ms  = 0;
static volatile LONG64        g_last_guard_warn_ms    = 0;
static volatile LONG          g_guard_triggered_count = 0;

static void mem_diag_periodic_tick() noexcept {
    if (!g_log_fn) return;

    const int64_t now_ms = static_cast<int64_t>(GetTickCount64());

    // Ultra-cheap system commit check (~50 ns, zero syscalls)
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms) && ms.ullTotalPageFile > 0) {
        const uint64_t used_pf  = (ms.ullTotalPageFile > ms.ullAvailPageFile)
                                      ? (ms.ullTotalPageFile - ms.ullAvailPageFile)
                                      : 0ULL;
        const uint64_t avail_mb = ms.ullAvailPageFile / (1024ULL * 1024ULL);
        const uint32_t load_pct = static_cast<uint32_t>((used_pf * 100ULL) / ms.ullTotalPageFile);

        if (load_pct >= 85u || avail_mb < 2560ULL) {
            const int64_t prev_warn = g_last_guard_warn_ms;
            if (prev_warn == 0 || (now_ms - prev_warn) >= 60000LL) {
                if (InterlockedCompareExchange64(&g_last_guard_warn_ms, now_ms, prev_warn) == prev_warn) {
                    InterlockedIncrement(&g_guard_triggered_count);
                    MemDiagPurgeFn pfn = g_purge_fn;
                    if (pfn) {
                        pfn(); // Proactively force mimalloc arena decommit before Windows Event 2004!
                    }
                    mem_diag_log_snapshot("HIGH_COMMIT_GUARD");
                    InterlockedExchange64(&g_last_periodic_log_ms, now_ms);
                    return;
                }
            }
        }
    }

    if (!g_diag_enabled || g_diag_interval_ms <= 0) {
        return;
    }
    const int64_t prev_log = g_last_periodic_log_ms;
    if ((now_ms - prev_log) >= g_diag_interval_ms) {
        if (InterlockedCompareExchange64(&g_last_periodic_log_ms, now_ms, prev_log) == prev_log) {
            mem_diag_log_snapshot("periodic");
        }
    }
}

} // namespace

size_t mem_diag_query_module_tls_bytes(HMODULE mod, size_t* out_image_bytes) noexcept {
    if (out_image_bytes) *out_image_bytes = 0;
    if (!mod) return 0;

    const uintptr_t base = reinterpret_cast<uintptr_t>(mod);
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<const void*>(base), &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT || mbi.RegionSize < sizeof(IMAGE_DOS_HEADER)) {
        return 0;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) {
        return 0;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + static_cast<size_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return 0;
    }

    const size_t img_sz = nt->OptionalHeader.SizeOfImage;
    if (out_image_bytes) {
        *out_image_bytes = img_sz;
    }

    const auto& tls_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dd.VirtualAddress == 0 ||
        tls_dd.VirtualAddress + sizeof(IMAGE_TLS_DIRECTORY64) > img_sz) {
        return 0;
    }

    const auto* tls_dir = reinterpret_cast<const IMAGE_TLS_DIRECTORY64*>(base + tls_dd.VirtualAddress);
    size_t raw_bytes = 0;
    if (tls_dir->EndAddressOfRawData >= tls_dir->StartAddressOfRawData) {
        raw_bytes = static_cast<size_t>(tls_dir->EndAddressOfRawData - tls_dir->StartAddressOfRawData);
    }
    return raw_bytes + static_cast<size_t>(tls_dir->SizeOfZeroFill);
}

MemDiagSnapshot mem_diag_capture_snapshot(HMODULE dll_mod) noexcept {
    MemDiagSnapshot snap{};
    constexpr double kInvMb = 1.0 / (1024.0 * 1024.0);

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        snap.phys_total_mb       = ms.ullTotalPhys / (1024ULL * 1024ULL);
        snap.phys_avail_mb       = ms.ullAvailPhys / (1024ULL * 1024ULL);
        snap.sys_commit_limit_mb = ms.ullTotalPageFile / (1024ULL * 1024ULL);
        snap.sys_commit_avail_mb = ms.ullAvailPageFile / (1024ULL * 1024ULL);
        snap.sys_commit_used_mb  = (snap.sys_commit_limit_mb > snap.sys_commit_avail_mb)
                                       ? (snap.sys_commit_limit_mb - snap.sys_commit_avail_mb)
                                       : 0ULL;
        if (ms.ullTotalPageFile > 0) {
            const uint64_t used_b = (ms.ullTotalPageFile > ms.ullAvailPageFile)
                                        ? (ms.ullTotalPageFile - ms.ullAvailPageFile)
                                        : 0ULL;
            snap.sys_commit_load_pct = static_cast<uint32_t>((used_b * 100ULL) / ms.ullTotalPageFile);
        }
    }

    if (K32GetProcessMemoryInfoFn fn = get_k32_proc_mem_fn()) {
        MtsProcessMemoryCountersEx pmc{};
        pmc.cb = sizeof(pmc);
        if (fn(GetCurrentProcess(), &pmc, sizeof(pmc))) {
            snap.private_usage_mb    = static_cast<double>(pmc.PrivateUsage) * kInvMb;
            snap.working_set_mb      = static_cast<double>(pmc.WorkingSetSize) * kInvMb;
            snap.peak_working_set_mb = static_cast<double>(pmc.PeakWorkingSetSize) * kInvMb;
            snap.peak_pagefile_mb    = static_cast<double>(pmc.PeakPagefileUsage) * kInvMb;
            snap.page_faults         = pmc.PageFaultCount;
        }
    }

    snap.thread_count = count_current_process_threads();

    // Walk process user virtual address space in a single streaming pass (zero heap allocations!)
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    uintptr_t addr     = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t hi = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    uint64_t commit_total   = 0;
    uint64_t commit_priv    = 0;
    uint64_t commit_img     = 0;
    uint64_t commit_map     = 0;
    uint64_t reserve_priv   = 0;

    PrivateAllocAccum cur_priv{};

    while (addr < hi) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<const void*>(addr), &mbi, sizeof(mbi)) == 0) {
            break;
        }
        const uintptr_t rbase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uint64_t  rsize = static_cast<uint64_t>(mbi.RegionSize);
        if (rsize == 0) {
            break;
        }

        if (mbi.State == MEM_COMMIT) {
            commit_total += rsize;
            if (mbi.Type == MEM_PRIVATE) {
                commit_priv += rsize;
            } else if (mbi.Type == MEM_IMAGE) {
                commit_img += rsize;
            } else if (mbi.Type == MEM_MAPPED) {
                commit_map += rsize;
            }
        } else if (mbi.State == MEM_RESERVE) {
            if (mbi.Type == MEM_PRIVATE) {
                reserve_priv += rsize;
            }
        }

        const uintptr_t abase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        if ((mbi.State == MEM_COMMIT || mbi.State == MEM_RESERVE) &&
            mbi.Type == MEM_PRIVATE && abase != 0)
        {
            if (abase != cur_priv.base) {
                classify_private_alloc(cur_priv, snap);
                cur_priv      = PrivateAllocAccum{};
                cur_priv.base = abase;
            }
            if (mbi.State == MEM_COMMIT) {
                cur_priv.commit_bytes += rsize;
                if ((mbi.Protect & PAGE_GUARD) != 0) {
                    cur_priv.has_guard = true;
                } else if (cur_priv.first_commit_addr == 0) {
                    cur_priv.first_commit_addr = rbase;
                    cur_priv.first_commit_prot = mbi.Protect;
                }
                if ((mbi.Protect & PAGE_EXECUTE_READWRITE) != 0) {
                    cur_priv.has_rwx = true;
                }
            } else {
                cur_priv.reserve_bytes += rsize;
            }
        } else if (cur_priv.base != 0) {
            classify_private_alloc(cur_priv, snap);
            cur_priv = PrivateAllocAccum{};
        }

        const uintptr_t next = rbase + static_cast<uintptr_t>(rsize);
        if (next <= addr) {
            break;
        }
        addr = next;
    }
    classify_private_alloc(cur_priv, snap);

    snap.vq_commit_total_mb    = static_cast<double>(commit_total) * kInvMb;
    snap.vq_commit_private_mb  = static_cast<double>(commit_priv) * kInvMb;
    snap.vq_commit_image_mb    = static_cast<double>(commit_img) * kInvMb;
    snap.vq_commit_mapped_mb   = static_cast<double>(commit_map) * kInvMb;
    snap.vq_reserve_private_mb = static_cast<double>(reserve_priv) * kInvMb;

    mts_get_hook_slab_stats(
        &snap.hook_slabs_count,
        &snap.hook_slabs_commit_bytes,
        &snap.hook_slabs_used_bytes);

    HMODULE target_dll = dll_mod ? dll_mod : g_dll_mod;
    if (target_dll) {
        snap.dll_tls_per_thread_bytes =
            mem_diag_query_module_tls_bytes(target_dll, &snap.dll_image_bytes);
    }
    return snap;
}

void mem_diag_init(
    HMODULE                dll_mod,
    MtLogFn                log_fn,
    MemDiagModuleSummaryFn mod_summary_fn) noexcept
{
    g_dll_mod        = dll_mod;
    g_log_fn         = log_fn;
    g_mod_summary_fn = mod_summary_fn;
    g_diag_enabled   = mts_env_bool(L"MTS_MEM_DIAG", false);

    int interval_s = mts_env_int(L"MTS_MEM_DIAG_INTERVAL_SEC", 30);
    if (interval_s < 5)    interval_s = 5;
    if (interval_s > 3600) interval_s = 3600;
    g_diag_interval_ms = static_cast<int64_t>(interval_s) * 1000LL;

    InterlockedExchange64(&g_last_periodic_log_ms, static_cast<int64_t>(GetTickCount64()));
    InterlockedExchange64(&g_last_guard_warn_ms, 0);
    InterlockedExchange(&g_guard_triggered_count, 0);

    if (g_log_fn) {
        mts_set_periodic_maint_cb(&mem_diag_periodic_tick);
    }

    if (g_diag_enabled) {
        mem_diag_log_snapshot("startup");
    } else if (g_log_fn) {
        // Emit concise startup low-commit / 16GB advisory if system commit headroom is tight
        MEMORYSTATUSEX ms{};
        ms.dwLength = sizeof(ms);
        if (GlobalMemoryStatusEx(&ms) && ms.ullTotalPageFile > 0) {
            const uint64_t phys_mb  = ms.ullTotalPhys / (1024ULL * 1024ULL);
            const uint64_t lim_mb   = ms.ullTotalPageFile / (1024ULL * 1024ULL);
            const uint64_t avail_mb = ms.ullAvailPageFile / (1024ULL * 1024ULL);
            const uint64_t used_mb  = (lim_mb > avail_mb) ? (lim_mb - avail_mb) : 0ULL;
            const uint32_t pct      = static_cast<uint32_t>((used_mb * 100ULL) / (lim_mb ? lim_mb : 1ULL));
            if (pct >= 80u || (phys_mb <= 18432ULL && avail_mb < 16384ULL)) {
                g_log_fn("MEM_GUARD NOTICE: phys=%lluMB sys_commit=%llu/%lluMB (%u%%, avail=%lluMB) | "
                         "For 16GB RAM + heavy modpacks (40+ mods), consider >=24-32GB pagefile or MTS_LOW_MEM_MODE=1 (set MTS_MEM_DIAG=1 for VirtualQuery details)",
                         static_cast<unsigned long long>(phys_mb),
                         static_cast<unsigned long long>(used_mb),
                         static_cast<unsigned long long>(lim_mb),
                         pct,
                         static_cast<unsigned long long>(avail_mb));
            }
        }
    }
}

void mem_diag_set_purge_cb(MemDiagPurgeFn purge_fn) noexcept {
    g_purge_fn = purge_fn;
}

void mem_diag_log_snapshot(const char* tag) noexcept {
    if (!g_log_fn) return;

    const MemDiagSnapshot s = mem_diag_capture_snapshot(g_dll_mod);
    const char* label = (tag && tag[0]) ? tag : "snap";

    g_log_fn("MEM_DIAG[%s] Proc: PrivateCommit=%.1fMB WorkingSet=%.1fMB (PeakWS=%.1fMB PeakCommit=%.1fMB) threads=%u faults=%u | "
             "Sys: RAM=%llu/%lluMB avail Commit=%llu/%lluMB (%u%%, avail=%lluMB)",
             label,
             s.private_usage_mb,
             s.working_set_mb,
             s.peak_working_set_mb,
             s.peak_pagefile_mb,
             s.thread_count,
             s.page_faults,
             static_cast<unsigned long long>(s.phys_avail_mb),
             static_cast<unsigned long long>(s.phys_total_mb),
             static_cast<unsigned long long>(s.sys_commit_used_mb),
             static_cast<unsigned long long>(s.sys_commit_limit_mb),
             s.sys_commit_load_pct,
             static_cast<unsigned long long>(s.sys_commit_avail_mb));

    g_log_fn("MEM_DIAG[%s] VQuery: CommitTotal=%.1fMB (Priv=%.1fMB Image=%.1fMB Mapped=%.1fMB) PrivReserve=%.1fMB | "
             "PrivBreakdown: mi_arenas=%.1fMB(%u,res=%.1fMB) nt_heap=%.1fMB(%u) stacks=%.2fMB(%u,res=%.1fMB) "
             "rwx=%.2fMB(%u) large>=16M=%.1fMB med1-15M=%.1fMB small<1M=%.1fMB",
             label,
             s.vq_commit_total_mb,
             s.vq_commit_private_mb,
             s.vq_commit_image_mb,
             s.vq_commit_mapped_mb,
             s.vq_reserve_private_mb,
             s.mimalloc_arenas_commit_mb,
             s.mimalloc_arenas_count,
             s.mimalloc_arenas_reserve_mb,
             s.nt_heap_segs_commit_mb,
             s.nt_heap_segs_count,
             s.thread_stacks_commit_mb,
             s.thread_stacks_count,
             s.thread_stacks_reserve_mb,
             s.rwx_slabs_commit_mb,
             s.rwx_slabs_count,
             s.other_large_ge16m_commit_mb,
             s.other_med_1_15m_commit_mb,
             s.other_small_lt1m_commit_mb);

    char mod_buf[384] = {};
    if (g_mod_summary_fn) {
        g_mod_summary_fn(mod_buf, sizeof(mod_buf));
    }
    const double dll_tls_total_mb =
        (static_cast<double>(s.dll_tls_per_thread_bytes) * static_cast<double>(s.thread_count)) /
        (1024.0 * 1024.0);
    g_log_fn("MEM_DIAG[%s] Plugin: dll_img=%.2fMB dll_static_tls=%.1fKB/thr(est=%.2fMB) hook_rwx=%zuKB(%zu/%zuKB used) %s",
             label,
             static_cast<double>(s.dll_image_bytes) / (1024.0 * 1024.0),
             static_cast<double>(s.dll_tls_per_thread_bytes) / 1024.0,
             dll_tls_total_mb,
             s.hook_slabs_commit_bytes / 1024u,
             s.hook_slabs_used_bytes / 1024u,
             s.hook_slabs_commit_bytes / 1024u,
             mod_buf);
}

void mem_diag_shutdown() noexcept {
    mts_set_periodic_maint_cb(nullptr);
    if (g_log_fn && (g_diag_enabled || InterlockedCompareExchange(&g_guard_triggered_count, 0, 0) > 0)) {
        mem_diag_log_snapshot("shutdown");
    }
    g_purge_fn       = nullptr;
    g_mod_summary_fn = nullptr;
    g_log_fn         = nullptr;
}

} // namespace mts
