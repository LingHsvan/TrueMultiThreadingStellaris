#include "mem_diag.h"
#include "hook.h"

#ifndef MI_STATIC_LIB
#define MI_STATIC_LIB
#endif
#if __has_include(<mimalloc.h>)
#include <mimalloc.h>
#else
#include "../third_party/mimalloc/include/mimalloc.h"
#endif

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <intrin.h>
#include <tlhelp32.h>

#pragma intrinsic(_ReturnAddress)

// Weak fallback so standalone unit tests that compile/link mem_diag.cpp without
// mimalloc_static.obj (e.g. test_hook, test_s7m_colony, test_s8d_storm_vis) link
// cleanly with zero unresolved symbols, while stellaris_mt.dll and test_mem_diag.exe
// bind directly to mimalloc's O(1) lock-free mi_is_in_heap_region().
extern "C" bool __cdecl mts_mi_is_in_heap_region_fallback(const void*) noexcept {
    return false;
}
#if defined(_MSC_VER)
#pragma comment(linker, "/alternatename:mi_is_in_heap_region=mts_mi_is_in_heap_region_fallback")
#endif

namespace mts {

namespace {

constexpr uint64_t k1Mb  = 1024ULL * 1024ULL;
constexpr uint64_t k16Mb = 16ULL * k1Mb;
constexpr uint64_t k32Mb = 32ULL * k1Mb;
constexpr double   kInvMb = 1.0 / (1024.0 * 1024.0);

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

static void format_protect_tag(DWORD prot, char* buf, size_t cap) noexcept {
    if (!buf || cap == 0) return;
    const char* base_str = "??";
    switch (prot & 0xFFu) {
        case PAGE_NOACCESS:          base_str = "NA";  break;
        case PAGE_READONLY:          base_str = "RO";  break;
        case PAGE_READWRITE:         base_str = "RW";  break;
        case PAGE_WRITECOPY:         base_str = "WCY"; break;
        case PAGE_EXECUTE:           base_str = "X";   break;
        case PAGE_EXECUTE_READ:      base_str = "RX";  break;
        case PAGE_EXECUTE_READWRITE: base_str = "RWX"; break;
        case PAGE_EXECUTE_WRITECOPY: base_str = "RWXC"; break;
        default:                     base_str = "UNK"; break;
    }
    const bool has_wc = (prot & PAGE_WRITECOMBINE) != 0;
    const bool has_nc = (prot & PAGE_NOCACHE) != 0;
    if (has_wc && has_nc) {
        std::snprintf(buf, cap, "%s+WC+NC", base_str);
    } else if (has_wc) {
        std::snprintf(buf, cap, "%s+WC", base_str);
    } else if (has_nc) {
        std::snprintf(buf, cap, "%s+NC", base_str);
    } else {
        std::snprintf(buf, cap, "%s", base_str);
    }
}

struct PrivateAllocAccum {
    uintptr_t base                    = 0;
    uintptr_t first_commit_addr       = 0;
    DWORD     first_commit_prot       = 0;
    DWORD     wc_nocache_prot         = 0;
    uint64_t  commit_bytes            = 0;
    uint64_t  wc_nocache_commit_bytes = 0;
    uint64_t  reserve_bytes           = 0;
    bool      has_guard               = false;
    bool      has_rwx                 = false;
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

// SEH-guarded wrapper around mimalloc's O(1) lock-free arena/segment-map lookup so a
// concurrent OS segment unmap between VirtualQuery and segment-cookie read can never fault.
static __declspec(noinline) bool seh_is_in_mi_heap_region(uintptr_t addr) noexcept {
    if (addr == 0) {
        return false;
    }
    __try {
        return mi_is_in_heap_region(reinterpret_cast<const void*>(addr));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static void insert_large_top4(
    MemDiagSnapshot& out,
    uintptr_t        base,
    uint64_t         commit_bytes,
    uint64_t         span_bytes,
    DWORD            protect) noexcept
{
    MemDiagLargeBlockInfo cand{};
    cand.base         = base;
    cand.commit_bytes = commit_bytes;
    cand.span_bytes   = span_bytes;
    cand.protect      = protect;

    constexpr uint32_t kCap = 4u;
    uint32_t n = out.large_ge16m_top_count;
    uint32_t pos = n;
    for (uint32_t i = 0; i < n; ++i) {
        const auto& cur = out.large_ge16m_top4[i];
        if (cand.commit_bytes > cur.commit_bytes ||
            (cand.commit_bytes == cur.commit_bytes && cand.span_bytes > cur.span_bytes))
        {
            pos = i;
            break;
        }
    }
    if (pos >= kCap) {
        return;
    }
    const uint32_t new_n = (n < kCap) ? (n + 1u) : kCap;
    for (uint32_t j = new_n - 1u; j > pos; --j) {
        out.large_ge16m_top4[j] = out.large_ge16m_top4[j - 1u];
    }
    out.large_ge16m_top4[pos] = cand;
    out.large_ge16m_top_count = new_n;
}

static void classify_private_alloc(const PrivateAllocAccum& a, MemDiagSnapshot& out) noexcept {
    if (a.base == 0 || (a.commit_bytes == 0 && a.reserve_bytes == 0)) {
        return;
    }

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

    // 1. Exact O(1) lock-free mimalloc arena/segment bitmap query (covers < 256 MiB arenas
    //    even when the leading 32 MiB block at a.base has been MEM_DECOMMITted).
    const uintptr_t aligned32_base = (a.base + (k32Mb - 1ULL)) & ~(k32Mb - 1ULL);
    if (seh_is_in_mi_heap_region(a.base) ||
        (a.first_commit_addr != 0 && a.first_commit_addr != a.base &&
         seh_is_in_mi_heap_region(a.first_commit_addr)) ||
        (aligned32_base != a.base && aligned32_base < a.base + span &&
         seh_is_in_mi_heap_region(aligned32_base)))
    {
        is_mi_arena = true;
    }

    // 2. NT Heap signature check & 32 MiB segment header fallback heuristic
    if (!is_mi_arena) {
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
    }

    if (is_mi_arena) {
        out.mimalloc_arenas_commit_mb  += c_mb;
        out.mimalloc_arenas_reserve_mb += r_mb;
        ++out.mimalloc_arenas_count;
    } else if (is_nt_heap) {
        out.nt_heap_segs_commit_mb += c_mb;
        ++out.nt_heap_segs_count;
    } else if (span >= k16Mb) {
        const uint64_t wc_bytes     = (a.wc_nocache_commit_bytes <= a.commit_bytes)
                                          ? a.wc_nocache_commit_bytes
                                          : a.commit_bytes;
        const uint64_t non_wc_bytes = a.commit_bytes - wc_bytes;
        out.gpu_wc_commit_mb            += static_cast<double>(wc_bytes) * kInvMb;
        out.other_large_ge16m_commit_mb += static_cast<double>(non_wc_bytes) * kInvMb;
        if (wc_bytes > 0) {
            ++out.gpu_wc_count;
        }
        if (a.commit_bytes >= k1Mb) {
            ++out.large_ge16m_count;
            const DWORD rep_prot = (wc_bytes > non_wc_bytes && a.wc_nocache_prot != 0)
                                       ? a.wc_nocache_prot
                                       : a.first_commit_prot;
            insert_large_top4(out, a.base, a.commit_bytes, span, rep_prot);
        }
    } else if (span >= k1Mb) {
        out.other_med_1_15m_commit_mb += c_mb;
    } else {
        out.other_small_lt1m_commit_mb += c_mb;
    }
}

// ============================================================================
// MTS_MEM_DIAG=1 Zero-Heap VirtualAlloc >= 16 MiB Caller-DLL Attribution Table
// ============================================================================
// Strictly gated on MTS_MEM_DIAG=1 (0 hooks and 0 overhead when MTS_MEM_DIAG=0).
// Uses fixed-size static .bss tables + dynamic TlsAlloc re-entrancy guard (0 static
// PE .tls bytes, 0 heap allocations inside VirtualAlloc/VirtualFree detours).

using VirtualAllocFn   = LPVOID(WINAPI*)(LPVOID, SIZE_T, DWORD, DWORD);
using VirtualAllocExFn = LPVOID(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
using VirtualFreeFn    = BOOL(WINAPI*)(LPVOID, SIZE_T, DWORD);
using VirtualFreeExFn  = BOOL(WINAPI*)(HANDLE, LPVOID, SIZE_T, DWORD);

constexpr uint32_t kMaxVaDllSlots = 64;
constexpr uint32_t kMaxVaRecords  = 1024;

struct VaDllSlot {
    HMODULE  mod_handle   = nullptr;
    char     dll_name[48] = {};
    uint64_t active_bytes = 0;
    uint32_t active_count = 0;
    bool     used         = false;
};

struct VaLargeRecord {
    uintptr_t base           = 0;
    uint64_t  reserved_bytes = 0;
    uint64_t  tracked_bytes  = 0;
    uint16_t  dll_idx        = 0;
    bool      counted_active = false;
};

static SRWLOCK          g_va_lock                = SRWLOCK_INIT;
static VaDllSlot        g_va_dll_slots[kMaxVaDllSlots] = {};
static uint32_t         g_va_dll_count           = 0;
static VaLargeRecord    g_va_records[kMaxVaRecords] = {};
static uint32_t         g_va_record_count        = 0;
static volatile LONG    g_va_record_count_atomic = 0;
static volatile LONG    g_va_tracking_active     = 0;
static bool             g_va_hooks_installed     = false;
static DWORD            g_va_reentry_tls         = TLS_OUT_OF_INDEXES;

static HookRecord       g_hk_rec_va              = {};
static HookRecord       g_hk_rec_va_ex           = {};
static HookRecord       g_hk_rec_vf              = {};
static HookRecord       g_hk_rec_vf_ex           = {};

static VirtualAllocFn   g_orig_VirtualAlloc      = nullptr;
static VirtualAllocExFn g_orig_VirtualAllocEx    = nullptr;
static VirtualFreeFn    g_orig_VirtualFree       = nullptr;
static VirtualFreeExFn  g_orig_VirtualFreeEx     = nullptr;

static bool is_target_current_process(HANDLE hProcess) noexcept {
    if (hProcess == GetCurrentProcess()) {
        return true;
    }
    if (!hProcess) {
        return false;
    }
    return GetProcessId(hProcess) == GetCurrentProcessId();
}

static bool enter_va_reentry_guard() noexcept {
    if (g_va_reentry_tls == TLS_OUT_OF_INDEXES) {
        return true;
    }
    if (TlsGetValue(g_va_reentry_tls) != nullptr) {
        return false;
    }
    TlsSetValue(g_va_reentry_tls, reinterpret_cast<LPVOID>(1));
    return true;
}

static void leave_va_reentry_guard() noexcept {
    if (g_va_reentry_tls != TLS_OUT_OF_INDEXES) {
        TlsSetValue(g_va_reentry_tls, nullptr);
    }
}

static void extract_lowercase_basename_from_wpath(
    const wchar_t* wpath,
    DWORD          wlen,
    char*          out_name,
    size_t         out_cap) noexcept
{
    if (!out_name || out_cap == 0) return;
    if (!wpath || wlen == 0) {
        std::snprintf(out_name, out_cap, "<unknown>");
        return;
    }
    DWORD start = 0;
    for (DWORD i = 0; i < wlen; ++i) {
        if (wpath[i] == L'\\' || wpath[i] == L'/') {
            start = i + 1u;
        }
    }
    size_t pos = 0;
    for (DWORD i = start; i < wlen && pos + 1u < out_cap; ++i) {
        wchar_t wc = wpath[i];
        if (wc == L'\0') break;
        char c = (wc < 0x80) ? static_cast<char>(wc) : '?';
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
        out_name[pos++] = c;
    }
    out_name[pos] = '\0';
    if (pos == 0) {
        std::snprintf(out_name, out_cap, "<unknown>");
    }
}

static uint16_t resolve_or_insert_dll_slot_locked(const void* caller_ret_addr) noexcept {
    HMODULE caller_mod = nullptr;
    if (caller_ret_addr) {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(caller_ret_addr),
            &caller_mod);
    }

    if (caller_mod != nullptr) {
        for (uint32_t i = 0; i < g_va_dll_count; ++i) {
            if (g_va_dll_slots[i].used && g_va_dll_slots[i].mod_handle == caller_mod) {
                return static_cast<uint16_t>(i);
            }
        }
    }

    char mod_name[48] = {};
    if (caller_mod != nullptr) {
        wchar_t wpath[MAX_PATH] = {};
        const DWORD wlen = GetModuleFileNameW(caller_mod, wpath, MAX_PATH);
        if (wlen > 0 && wlen < MAX_PATH) {
            extract_lowercase_basename_from_wpath(wpath, wlen, mod_name, sizeof(mod_name));
        } else {
            std::snprintf(mod_name, sizeof(mod_name), "<mod:0x%llx>",
                          static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(caller_mod)));
        }
    } else {
        std::snprintf(mod_name, sizeof(mod_name), "<jit/anon>");
    }

    for (uint32_t i = 0; i < g_va_dll_count; ++i) {
        if (g_va_dll_slots[i].used && _stricmp(g_va_dll_slots[i].dll_name, mod_name) == 0) {
            g_va_dll_slots[i].mod_handle = caller_mod;
            return static_cast<uint16_t>(i);
        }
    }

    if (g_va_dll_count < kMaxVaDllSlots) {
        const uint32_t idx = g_va_dll_count++;
        VaDllSlot& s = g_va_dll_slots[idx];
        s = VaDllSlot{};
        s.mod_handle = caller_mod;
        strncpy_s(s.dll_name, sizeof(s.dll_name), mod_name, _TRUNCATE);
        s.used = true;
        return static_cast<uint16_t>(idx);
    }

    // Overflow bucket into last slot
    return static_cast<uint16_t>(kMaxVaDllSlots - 1u);
}

static void record_va_alloc(
    const void* caller_ret_addr,
    LPVOID      req_addr,
    LPVOID      res_addr,
    SIZE_T      dwSize,
    DWORD       flAllocationType) noexcept
{
    if (!res_addr || dwSize == 0) return;

    const DWORD saved_err = GetLastError();
    if (!enter_va_reentry_guard()) {
        SetLastError(saved_err);
        return;
    }

    const uintptr_t addr       = reinterpret_cast<uintptr_t>(res_addr);
    const uint64_t  aligned_sz = (static_cast<uint64_t>(dwSize) + 0xFFFULL) & ~0xFFFULL;
    const bool      has_resv   = (flAllocationType & MEM_RESERVE) != 0 || (req_addr == nullptr);
    const bool      has_commit = (flAllocationType & MEM_COMMIT) != 0;

    AcquireSRWLockExclusive(&g_va_lock);

    // 1. Check if this commits pages inside an already-tracked >= 16 MiB reserved block
    if (!has_resv && has_commit) {
        for (uint32_t i = 0; i < g_va_record_count; ++i) {
            VaLargeRecord& rec = g_va_records[i];
            if (addr >= rec.base && addr < rec.base + rec.reserved_bytes) {
                const uint64_t cap_rem = (rec.reserved_bytes > rec.tracked_bytes)
                                             ? (rec.reserved_bytes - rec.tracked_bytes)
                                             : 0ULL;
                const uint64_t add_b   = (aligned_sz < cap_rem) ? aligned_sz : cap_rem;
                if (add_b > 0) {
                    rec.tracked_bytes += add_b;
                    VaDllSlot& ds = g_va_dll_slots[rec.dll_idx];
                    ds.active_bytes += add_b;
                    if (!rec.counted_active) {
                        rec.counted_active = true;
                        ++ds.active_count;
                    }
                }
                ReleaseSRWLockExclusive(&g_va_lock);
                leave_va_reentry_guard();
                SetLastError(saved_err);
                return;
            }
        }
    }

    // 2. Otherwise only record allocations >= 16 MiB
    if (aligned_sz >= k16Mb) {
        // Guard against duplicate base entry if an address was recycled without intercepted free
        for (uint32_t i = 0; i < g_va_record_count; ++i) {
            if (g_va_records[i].base == addr) {
                VaLargeRecord& old_rec = g_va_records[i];
                VaDllSlot& old_ds = g_va_dll_slots[old_rec.dll_idx];
                old_ds.active_bytes = (old_ds.active_bytes >= old_rec.tracked_bytes)
                                          ? (old_ds.active_bytes - old_rec.tracked_bytes)
                                          : 0ULL;
                if (old_rec.counted_active && old_ds.active_count > 0) {
                    --old_ds.active_count;
                }
                g_va_records[i] = g_va_records[--g_va_record_count];
                break;
            }
        }

        if (g_va_record_count < kMaxVaRecords) {
            const uint16_t dll_idx = resolve_or_insert_dll_slot_locked(caller_ret_addr);
            VaLargeRecord& rec = g_va_records[g_va_record_count++];
            rec.base           = addr;
            rec.reserved_bytes = aligned_sz;
            rec.tracked_bytes  = has_commit ? aligned_sz : 0ULL;
            rec.dll_idx        = dll_idx;
            rec.counted_active = has_commit;
            if (has_commit) {
                g_va_dll_slots[dll_idx].active_bytes += aligned_sz;
                ++g_va_dll_slots[dll_idx].active_count;
            }
            InterlockedExchange(&g_va_record_count_atomic, static_cast<LONG>(g_va_record_count));
        }
    }

    ReleaseSRWLockExclusive(&g_va_lock);
    leave_va_reentry_guard();
    SetLastError(saved_err);
}

static void record_va_free(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType) noexcept {
    if (!lpAddress) return;
    if ((dwFreeType & (MEM_RELEASE | MEM_DECOMMIT)) == 0) return;

    const DWORD saved_err = GetLastError();
    if (!enter_va_reentry_guard()) {
        SetLastError(saved_err);
        return;
    }

    const uintptr_t addr = reinterpret_cast<uintptr_t>(lpAddress);

    AcquireSRWLockExclusive(&g_va_lock);

    if ((dwFreeType & MEM_RELEASE) != 0) {
        for (uint32_t i = 0; i < g_va_record_count; ++i) {
            VaLargeRecord& rec = g_va_records[i];
            if (rec.base == addr) {
                VaDllSlot& ds = g_va_dll_slots[rec.dll_idx];
                ds.active_bytes = (ds.active_bytes >= rec.tracked_bytes)
                                      ? (ds.active_bytes - rec.tracked_bytes)
                                      : 0ULL;
                if (rec.counted_active && ds.active_count > 0) {
                    --ds.active_count;
                }
                g_va_records[i] = g_va_records[--g_va_record_count];
                InterlockedExchange(&g_va_record_count_atomic, static_cast<LONG>(g_va_record_count));
                break;
            }
        }
    } else if ((dwFreeType & MEM_DECOMMIT) != 0) {
        const uint64_t decommit_sz = (dwSize == 0)
                                         ? UINT64_MAX
                                         : ((static_cast<uint64_t>(dwSize) + 0xFFFULL) & ~0xFFFULL);
        for (uint32_t i = 0; i < g_va_record_count; ++i) {
            VaLargeRecord& rec = g_va_records[i];
            if (addr >= rec.base && addr < rec.base + rec.reserved_bytes) {
                const uint64_t sub_b = (decommit_sz < rec.tracked_bytes) ? decommit_sz : rec.tracked_bytes;
                if (sub_b > 0) {
                    rec.tracked_bytes -= sub_b;
                    VaDllSlot& ds = g_va_dll_slots[rec.dll_idx];
                    ds.active_bytes = (ds.active_bytes >= sub_b) ? (ds.active_bytes - sub_b) : 0ULL;
                    if (rec.tracked_bytes == 0 && rec.counted_active) {
                        rec.counted_active = false;
                        if (ds.active_count > 0) {
                            --ds.active_count;
                        }
                    }
                }
                break;
            }
        }
    }

    ReleaseSRWLockExclusive(&g_va_lock);
    leave_va_reentry_guard();
    SetLastError(saved_err);
}

static __declspec(noinline) LPVOID WINAPI hk_VirtualAlloc(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  flAllocationType,
    DWORD  flProtect) noexcept
{
    const void* caller_ret = _ReturnAddress();
    LPVOID res = g_orig_VirtualAlloc(lpAddress, dwSize, flAllocationType, flProtect);
    if (res && InterlockedCompareExchange(&g_va_tracking_active, 0, 0) != 0) {
        if (dwSize >= k16Mb ||
            (lpAddress != nullptr &&
             (flAllocationType & (MEM_COMMIT | MEM_RESERVE)) == MEM_COMMIT &&
             InterlockedCompareExchange(&g_va_record_count_atomic, 0, 0) > 0))
        {
            record_va_alloc(caller_ret, lpAddress, res, dwSize, flAllocationType);
        }
    }
    return res;
}

static __declspec(noinline) LPVOID WINAPI hk_VirtualAllocEx(
    HANDLE hProcess,
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  flAllocationType,
    DWORD  flProtect) noexcept
{
    const void* caller_ret = _ReturnAddress();
    LPVOID res = g_orig_VirtualAllocEx(hProcess, lpAddress, dwSize, flAllocationType, flProtect);
    if (res && InterlockedCompareExchange(&g_va_tracking_active, 0, 0) != 0) {
        if ((dwSize >= k16Mb ||
             (lpAddress != nullptr &&
              (flAllocationType & (MEM_COMMIT | MEM_RESERVE)) == MEM_COMMIT &&
              InterlockedCompareExchange(&g_va_record_count_atomic, 0, 0) > 0)) &&
            is_target_current_process(hProcess))
        {
            record_va_alloc(caller_ret, lpAddress, res, dwSize, flAllocationType);
        }
    }
    return res;
}

static __declspec(noinline) BOOL WINAPI hk_VirtualFree(
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  dwFreeType) noexcept
{
    const BOOL ok = g_orig_VirtualFree(lpAddress, dwSize, dwFreeType);
    if (ok && lpAddress &&
        InterlockedCompareExchange(&g_va_tracking_active, 0, 0) != 0 &&
        InterlockedCompareExchange(&g_va_record_count_atomic, 0, 0) > 0)
    {
        record_va_free(lpAddress, dwSize, dwFreeType);
    }
    return ok;
}

static __declspec(noinline) BOOL WINAPI hk_VirtualFreeEx(
    HANDLE hProcess,
    LPVOID lpAddress,
    SIZE_T dwSize,
    DWORD  dwFreeType) noexcept
{
    const BOOL ok = g_orig_VirtualFreeEx(hProcess, lpAddress, dwSize, dwFreeType);
    if (ok && lpAddress &&
        InterlockedCompareExchange(&g_va_tracking_active, 0, 0) != 0 &&
        InterlockedCompareExchange(&g_va_record_count_atomic, 0, 0) > 0 &&
        is_target_current_process(hProcess))
    {
        record_va_free(lpAddress, dwSize, dwFreeType);
    }
    return ok;
}

static uintptr_t resolve_vm_api_target(const char* proc_name) noexcept {
    HMODULE kb  = GetModuleHandleW(L"kernelbase.dll");
    FARPROC fn  = kb ? GetProcAddress(kb, proc_name) : nullptr;
    if (!fn) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        fn = k32 ? GetProcAddress(k32, proc_name) : nullptr;
    }
    return reinterpret_cast<uintptr_t>(fn);
}

static void reset_va_attribution_tables() noexcept {
    AcquireSRWLockExclusive(&g_va_lock);
    for (uint32_t i = 0; i < g_va_dll_count; ++i) {
        g_va_dll_slots[i] = VaDllSlot{};
    }
    g_va_dll_count    = 0;
    g_va_record_count = 0;
    InterlockedExchange(&g_va_record_count_atomic, 0);
    ReleaseSRWLockExclusive(&g_va_lock);
}

static void enable_va_attribution_hooks() noexcept {
    reset_va_attribution_tables();

    if (!g_va_hooks_installed) {
        if (g_va_reentry_tls == TLS_OUT_OF_INDEXES) {
            g_va_reentry_tls = TlsAlloc();
        }

        const uintptr_t t_va    = resolve_vm_api_target("VirtualAlloc");
        const uintptr_t t_va_ex = resolve_vm_api_target("VirtualAllocEx");
        const uintptr_t t_vf    = resolve_vm_api_target("VirtualFree");
        const uintptr_t t_vf_ex = resolve_vm_api_target("VirtualFreeEx");

        // Install consumers (VirtualFree/VirtualFreeEx) BEFORE producers (VirtualAlloc/VirtualAllocEx)
        bool ok_vf = false;
        if (t_vf != 0) {
            if (hook_install_raw(t_vf, reinterpret_cast<uintptr_t>(&hk_VirtualFree),
                                 nullptr, 0, &g_hk_rec_vf) == HookStatus::Ok) {
                g_orig_VirtualFree = reinterpret_cast<VirtualFreeFn>(g_hk_rec_vf.trampoline_addr);
                ok_vf = true;
            }
        }
        if (ok_vf && t_vf_ex != 0 && t_vf_ex != t_vf) {
            if (hook_install_raw(t_vf_ex, reinterpret_cast<uintptr_t>(&hk_VirtualFreeEx),
                                 nullptr, 0, &g_hk_rec_vf_ex) == HookStatus::Ok) {
                g_orig_VirtualFreeEx = reinterpret_cast<VirtualFreeExFn>(g_hk_rec_vf_ex.trampoline_addr);
            }
        }

        bool ok_va = false;
        if (ok_vf && t_va != 0 && t_va != t_vf && t_va != t_vf_ex) {
            if (hook_install_raw(t_va, reinterpret_cast<uintptr_t>(&hk_VirtualAlloc),
                                 nullptr, 0, &g_hk_rec_va) == HookStatus::Ok) {
                g_orig_VirtualAlloc = reinterpret_cast<VirtualAllocFn>(g_hk_rec_va.trampoline_addr);
                ok_va = true;
            }
        }
        if (ok_va && t_va_ex != 0 && t_va_ex != t_va && t_va_ex != t_vf && t_va_ex != t_vf_ex) {
            if (hook_install_raw(t_va_ex, reinterpret_cast<uintptr_t>(&hk_VirtualAllocEx),
                                 nullptr, 0, &g_hk_rec_va_ex) == HookStatus::Ok) {
                g_orig_VirtualAllocEx = reinterpret_cast<VirtualAllocExFn>(g_hk_rec_va_ex.trampoline_addr);
            }
        }

        if (!ok_va) {
            if (g_hk_rec_vf_ex.installed) hook_uninstall(&g_hk_rec_vf_ex);
            if (g_hk_rec_vf.installed)    hook_uninstall(&g_hk_rec_vf);
            g_orig_VirtualFreeEx = nullptr;
            g_orig_VirtualFree   = nullptr;
            return;
        }
        g_va_hooks_installed = true;
    }

    InterlockedExchange(&g_va_tracking_active, 1);
}

static void populate_snapshot_dll_attribution(MemDiagSnapshot& snap) noexcept {
    snap.large16m_dll_count = 0;
    if (InterlockedCompareExchange(&g_va_tracking_active, 0, 0) == 0) {
        return;
    }

    MemDiagDllLargeAttribution temp[kMaxVaDllSlots] = {};
    uint32_t count = 0;

    AcquireSRWLockShared(&g_va_lock);
    for (uint32_t i = 0; i < g_va_dll_count && count < kMaxVaDllSlots; ++i) {
        const VaDllSlot& s = g_va_dll_slots[i];
        if (!s.used || s.active_bytes == 0) {
            continue;
        }
        MemDiagDllLargeAttribution& dst = temp[count++];
        strncpy_s(dst.dll_name, sizeof(dst.dll_name), s.dll_name, _TRUNCATE);
        dst.active_bytes = s.active_bytes;
        dst.active_mb    = static_cast<double>(s.active_bytes) * kInvMb;
        dst.active_count = s.active_count;
    }
    ReleaseSRWLockShared(&g_va_lock);

    std::sort(temp, temp + count, [](const MemDiagDllLargeAttribution& a, const MemDiagDllLargeAttribution& b) {
        return a.active_bytes > b.active_bytes;
    });

    const uint32_t out_n = (count < 8u) ? count : 8u;
    for (uint32_t i = 0; i < out_n; ++i) {
        snap.large16m_by_dll[i] = temp[i];
    }
    snap.large16m_dll_count = out_n;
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

static void mem_diag_emit_snapshot(const char* tag, const MemDiagSnapshot& s) noexcept {
    if (!g_log_fn) return;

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

    char top4_buf[192] = {};
    if (s.large_ge16m_top_count == 0) {
        std::snprintf(top4_buf, sizeof(top4_buf), "none");
    } else {
        size_t pos = 0;
        for (uint32_t i = 0; i < s.large_ge16m_top_count; ++i) {
            const auto& blk = s.large_ge16m_top4[i];
            char ptag[24] = {};
            format_protect_tag(blk.protect, ptag, sizeof(ptag));
            const int n = std::snprintf(
                top4_buf + pos,
                (pos < sizeof(top4_buf)) ? (sizeof(top4_buf) - pos) : 0u,
                "%s%.1fMB:%s",
                (i == 0) ? "" : ", ",
                static_cast<double>(blk.commit_bytes) * kInvMb,
                ptag);
            if (n > 0) {
                const size_t adv = static_cast<size_t>(n);
                pos = (pos + adv < sizeof(top4_buf)) ? (pos + adv) : (sizeof(top4_buf) - 1u);
            }
        }
    }

    char dll_buf[384] = {};
    if (!mem_diag_is_va_attribution_active()) {
        std::snprintf(dll_buf, sizeof(dll_buf), "off(MTS_MEM_DIAG=0)");
    } else if (s.large16m_dll_count == 0) {
        std::snprintf(dll_buf, sizeof(dll_buf), "none");
    } else {
        size_t pos = 0;
        for (uint32_t i = 0; i < s.large16m_dll_count; ++i) {
            const auto& e = s.large16m_by_dll[i];
            const int n = std::snprintf(
                dll_buf + pos,
                (pos < sizeof(dll_buf)) ? (sizeof(dll_buf) - pos) : 0u,
                "%s%s:%.1fMB(%u)",
                (i == 0) ? "" : ", ",
                e.dll_name,
                e.active_mb,
                e.active_count);
            if (n > 0) {
                const size_t adv = static_cast<size_t>(n);
                pos = (pos + adv < sizeof(dll_buf)) ? (pos + adv) : (sizeof(dll_buf) - 1u);
            }
        }
    }

    g_log_fn("MEM_DIAG[%s] VQuery: CommitTotal=%.1fMB (Priv=%.1fMB Image=%.1fMB Mapped=%.1fMB) PrivReserve=%.1fMB | "
             "PrivBreakdown: mi_arenas=%.1fMB(%u,res=%.1fMB) nt_heap=%.1fMB(%u) stacks=%.2fMB(%u,res=%.1fMB) "
             "rwx=%.2fMB(%u) large>=16M=%.1fMB gpu_wc=%.1fMB(%u) med1-15M=%.1fMB small<1M=%.1fMB | "
             "large16m_top4=[%s] large16m_by_dll=[%s]",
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
             s.gpu_wc_commit_mb,
             s.gpu_wc_count,
             s.other_med_1_15m_commit_mb,
             s.other_small_lt1m_commit_mb,
             top4_buf,
             dll_buf);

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
                    (void)mem_diag_run_high_commit_guard();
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

MemDiagPurgeDelta mem_diag_compute_purge_delta(
    const MemDiagSnapshot& pre_snap,
    const MemDiagSnapshot& post_snap) noexcept
{
    MemDiagPurgeDelta d{};
    d.pre_priv_mb   = pre_snap.private_usage_mb;
    d.post_priv_mb  = post_snap.private_usage_mb;
    d.freed_priv_mb = pre_snap.private_usage_mb - post_snap.private_usage_mb;
    d.pre_mi_mb     = pre_snap.mimalloc_arenas_commit_mb;
    d.post_mi_mb    = post_snap.mimalloc_arenas_commit_mb;
    d.freed_mi_mb   = pre_snap.mimalloc_arenas_commit_mb - post_snap.mimalloc_arenas_commit_mb;
    return d;
}

MemDiagPurgeDelta mem_diag_run_high_commit_guard() noexcept {
    InterlockedIncrement(&g_guard_triggered_count);

    const MemDiagSnapshot pre_snap = mem_diag_capture_snapshot(g_dll_mod);
    MemDiagPurgeFn pfn = g_purge_fn;
    if (pfn) {
        pfn(); // Proactively force mimalloc arena decommit before Windows Event 2004!
    }
    const MemDiagSnapshot post_snap = mem_diag_capture_snapshot(g_dll_mod);
    const MemDiagPurgeDelta delta = mem_diag_compute_purge_delta(pre_snap, post_snap);

    if (g_log_fn) {
        g_log_fn("MEM_DIAG[HIGH_COMMIT_GUARD] Purge: cb=%s "
                 "pre_priv_mb=%.1f post_priv_mb=%.1f freed_priv_mb=%.1f "
                 "pre_mi_mb=%.1f post_mi_mb=%.1f freed_mi_mb=%.1f",
                 pfn ? "invoked" : "none",
                 delta.pre_priv_mb,
                 delta.post_priv_mb,
                 delta.freed_priv_mb,
                 delta.pre_mi_mb,
                 delta.post_mi_mb,
                 delta.freed_mi_mb);
    }
    mem_diag_emit_snapshot("HIGH_COMMIT_GUARD", post_snap);
    return delta;
}

bool mem_diag_is_va_attribution_active() noexcept {
    return InterlockedCompareExchange(&g_va_tracking_active, 0, 0) != 0;
}

MemDiagSnapshot mem_diag_capture_snapshot(HMODULE dll_mod) noexcept {
    MemDiagSnapshot snap{};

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

    uint64_t commit_total = 0;
    uint64_t commit_priv  = 0;
    uint64_t commit_img   = 0;
    uint64_t commit_map   = 0;
    uint64_t reserve_priv = 0;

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
                if ((mbi.Protect & (PAGE_WRITECOMBINE | PAGE_NOCACHE)) != 0) {
                    cur_priv.wc_nocache_commit_bytes += rsize;
                    if (cur_priv.wc_nocache_prot == 0) {
                        cur_priv.wc_nocache_prot = mbi.Protect;
                    }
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

    populate_snapshot_dll_attribution(snap);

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
        enable_va_attribution_hooks();
        mem_diag_log_snapshot("startup");
    } else {
        InterlockedExchange(&g_va_tracking_active, 0);
        if (g_log_fn) {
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
}

void mem_diag_set_purge_cb(MemDiagPurgeFn purge_fn) noexcept {
    g_purge_fn = purge_fn;
}

void mem_diag_log_snapshot(const char* tag) noexcept {
    if (!g_log_fn) return;
    const MemDiagSnapshot s = mem_diag_capture_snapshot(g_dll_mod);
    mem_diag_emit_snapshot(tag, s);
}

void mem_diag_shutdown() noexcept {
    mts_set_periodic_maint_cb(nullptr);
    if (g_log_fn && (g_diag_enabled || InterlockedCompareExchange(&g_guard_triggered_count, 0, 0) > 0)) {
        mem_diag_log_snapshot("shutdown");
    }
    InterlockedExchange(&g_va_tracking_active, 0);
    reset_va_attribution_tables();
    g_diag_enabled   = false;
    g_purge_fn       = nullptr;
    g_mod_summary_fn = nullptr;
    g_log_fn         = nullptr;
}

} // namespace mts
