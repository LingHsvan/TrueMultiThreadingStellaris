#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "hook.h"
#include "opt_s8d_storm_vis.h"

#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <queue>
#include <random>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>

namespace {

std::atomic<int> g_pass{0};
std::atomic<int> g_fail{0};

void check(bool cond, const char* msg) {
    if (cond) {
        g_pass.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_fail.fetch_add(1, std::memory_order_relaxed);
        std::printf("[FAIL] %s\n", msg);
    }
}

using namespace mts::s8;

// ============================================================================
// Mock Clausewitz Engine Structs (Exact Stellaris v4.6.2 Field Offsets)
// ============================================================================
uint8_t __fastcall mock_is_valid_true(const void*)  { return 1u; }
uint8_t __fastcall mock_is_valid_false(const void*) { return 0u; }

const void* __fastcall mock_galobj_get_coord(const void* iface_plus28) {
    return static_cast<const uint8_t*>(iface_plus28) + (s8d_rva::kGalObjCoordObjOff - s8d_rva::kGalObjCoordIfaceOff);
}

void* g_vtable_valid[4]   = { nullptr, reinterpret_cast<void*>(&mock_is_valid_true),  nullptr, nullptr };
void* g_vtable_invalid[4] = { nullptr, reinterpret_cast<void*>(&mock_is_valid_false), nullptr, nullptr };
void* g_vtable_coord[4]   = { nullptr, reinterpret_cast<void*>(&mock_galobj_get_coord), nullptr, nullptr };

struct MockPoolSlot {
    uint64_t meta = 0;
    void*    ptr  = nullptr;
};
static_assert(sizeof(MockPoolSlot) == 16, "CEntityPool slot must be 16 bytes");

struct MockEntityPool {
    uint8_t                   raw[0x30]{};
    std::vector<MockPoolSlot> slots;

    void init(uint32_t cap, int32_t max_id) {
        slots.assign(cap, MockPoolSlot{});
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<MockPoolSlot**>(raw + s8d_rva::kPoolSlotsOff) = slots.data();
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kPoolCapOff)        = cap;
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kPoolMaxIdOff)       = max_id;
    }

    void bind(uint32_t idx, void* ent) {
        if (idx < slots.size()) {
            slots[idx].ptr = ent;
        }
    }
};

struct MockHyperlane {
    uint8_t raw[0x20]{};
    void set_target(uint32_t h) {
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kHyperlaneTargetOff) = h;
    }
};

struct MockGalObj {
    uint8_t                    raw[0x700]{};
    std::vector<MockHyperlane> hyperlanes;
    std::vector<uint32_t>      bypasses;
    std::vector<uint32_t>      stations;
    std::vector<uint32_t>      megas;

    void init(uint32_t handle, bool valid, int64_t x, int64_t y) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<void***>(raw) = valid ? g_vtable_valid : g_vtable_invalid;
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kGalObjHandleOff) = handle;
        *reinterpret_cast<void***>(raw + s8d_rva::kGalObjCoordIfaceOff) = g_vtable_coord;
        *reinterpret_cast<int64_t*>(raw + s8d_rva::kGalObjCoordObjOff + 0x08u) = x;
        *reinterpret_cast<int64_t*>(raw + s8d_rva::kGalObjCoordObjOff + 0x10u) = y;
    }

    void sync_arrays() {
        *reinterpret_cast<void**>(raw + s8d_rva::kGalObjHyperDataOff) =
            hyperlanes.empty() ? nullptr : hyperlanes.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kGalObjHyperCntOff) =
            static_cast<int32_t>(hyperlanes.size());

        *reinterpret_cast<uint32_t**>(raw + s8d_rva::kGalObjBpDataOff) =
            bypasses.empty() ? nullptr : bypasses.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kGalObjBpCntOff) =
            static_cast<int32_t>(bypasses.size());

        *reinterpret_cast<uint32_t**>(raw + s8d_rva::kGalObjStationsDataOff) =
            stations.empty() ? nullptr : stations.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kGalObjStationsCntOff) =
            static_cast<int32_t>(stations.size());

        *reinterpret_cast<uint32_t**>(raw + s8d_rva::kGalObjMegasDataOff) =
            megas.empty() ? nullptr : megas.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kGalObjMegasCntOff) =
            static_cast<int32_t>(megas.size());
    }
};

struct MockBypass {
    uint8_t               raw[0x90]{};
    std::vector<uint32_t> conns;

    void init(uint32_t handle, bool valid, uint32_t sys_handle) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<void***>(raw) = valid ? g_vtable_valid : g_vtable_invalid;
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kBypassHandleOff) = handle;
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kBypassSystemOff) = sys_handle;
    }

    void sync_conns() {
        *reinterpret_cast<uint32_t**>(raw + s8d_rva::kBypassConnDataOff) =
            conns.empty() ? nullptr : conns.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kBypassConnCntOff) =
            static_cast<int32_t>(conns.size());
    }
};

struct MockCountry {
    uint8_t               raw[0x3a00]{};
    std::vector<uint32_t> border_list1;
    std::vector<uint32_t> border_list2;
    std::vector<uint32_t> border_all_sys;
    std::vector<uint32_t> usable_bypasses;
    std::vector<uint8_t>  bp_access;
    std::vector<uint32_t> colonies;

    void init(uint32_t handle, bool can_use_bypasses) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<void***>(raw + s8d_rva::kCountryIface18Off) =
            can_use_bypasses ? g_vtable_valid : g_vtable_invalid;
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kCountryHandleOff) = handle;
        // CCountryBorders starts at +0x3360, with +0x00 pointing back to CCountry*
        *reinterpret_cast<void**>(raw + 0x3360u + s8d_rva::kBordersCountryPtrOff) = raw;
    }

    uint8_t* borders_ptr() noexcept { return raw + 0x3360u; }

    void sync_arrays() {
        uint8_t* b = borders_ptr();
        *reinterpret_cast<void**>(b + s8d_rva::kBordersCountryPtrOff) = raw;
        *reinterpret_cast<uint32_t**>(b + s8d_rva::kBordersList1DataOff) =
            border_list1.empty() ? nullptr : border_list1.data();
        *reinterpret_cast<int32_t*>(b + s8d_rva::kBordersList1CntOff) =
            static_cast<int32_t>(border_list1.size());
        *reinterpret_cast<uint32_t**>(b + s8d_rva::kBordersList2DataOff) =
            border_list2.empty() ? nullptr : border_list2.data();
        *reinterpret_cast<int32_t*>(b + s8d_rva::kBordersList2CntOff) =
            static_cast<int32_t>(border_list2.size());

        *reinterpret_cast<uint32_t**>(raw + s8d_rva::kCountryBorderAllSysDataOff) =
            border_all_sys.empty() ? nullptr : border_all_sys.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kCountryBorderAllSysCntOff) =
            static_cast<int32_t>(border_all_sys.size());

        *reinterpret_cast<uint32_t**>(raw + s8d_rva::kCountryUsableBpDataOff) =
            usable_bypasses.empty() ? nullptr : usable_bypasses.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kCountryUsableBpCntOff) =
            static_cast<int32_t>(usable_bypasses.size());

        *reinterpret_cast<uint8_t**>(raw + s8d_rva::kCountryBpAccessDataOff) =
            bp_access.empty() ? nullptr : bp_access.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kCountryBpAccessCntOff) =
            static_cast<int32_t>(bp_access.size());

        *reinterpret_cast<uint32_t**>(raw + s8d_rva::kCountryColoniesDataOff) =
            colonies.empty() ? nullptr : colonies.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kCountryColoniesCntOff) =
            static_cast<int32_t>(colonies.size());
    }
};

struct MockSpecies {
    uint8_t  raw[0x50]{};
    uint8_t  happy_flag = 1u;

    void init(uint32_t handle, bool valid, uint8_t happy = 1u) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<void***>(raw + s8d_rva::kEntitySubObj08Off) =
            valid ? g_vtable_valid : g_vtable_invalid;
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kEntityHandle10Off) = handle;
        happy_flag = happy;
    }
};

struct MockPopGroup {
    uint8_t raw[0x400]{};
    void init(uint32_t handle, uint32_t species_handle, int32_t pop_amount) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<void***>(raw + s8d_rva::kEntitySubObj08Off) = g_vtable_valid;
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kEntityHandle10Off) = handle;
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kPopGroupSpeciesHandleOff) = species_handle;
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kPopGroupPopAmountOff) = pop_amount;
    }
};

struct MockPlanet {
    uint8_t               raw[0x60]{};
    std::vector<uint32_t> pop_groups;

    void init(uint32_t handle) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<void***>(raw + s8d_rva::kEntitySubObj08Off) = g_vtable_valid;
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kEntityHandle10Off) = handle;
    }

    void sync() {
        *reinterpret_cast<uint32_t**>(raw + s8d_rva::kPlanetPopGroupsDataOff) =
            pop_groups.empty() ? nullptr : pop_groups.data();
        *reinterpret_cast<int32_t*>(raw + s8d_rva::kPlanetPopGroupsCntOff) =
            static_cast<int32_t>(pop_groups.size());
    }
};

struct MockStationClass {
    uint8_t raw[0x2700]{};
    void init(int64_t usage) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<int64_t*>(raw + s8d_rva::kStationClassUsageOff) = usage;
    }
};

struct MockStation {
    uint8_t raw[0x200]{};
    void init(uint32_t handle, uint32_t owner_h, MockStationClass* cls) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kStationHandleOff) = handle;
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kStationOwnerHandleOff) = owner_h;
        *reinterpret_cast<void**>(raw + s8d_rva::kStationClassPtrOff) = cls ? cls->raw : nullptr;
    }
};

struct MockMegaType {
    uint8_t raw[0x350]{};
    void init(int64_t usage) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<int64_t*>(raw + s8d_rva::kMegaTypeUsageOff) = usage;
    }
};

struct MockMega {
    uint8_t raw[0x8c0]{};
    void*   owner = nullptr;
    void init(uint32_t handle, void* owner_ptr, MockMegaType* tp) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<uint32_t*>(raw + s8d_rva::kMegaHandleOff) = handle;
        *reinterpret_cast<void**>(raw + s8d_rva::kMegaTypePtrOff) = tp ? tp->raw : nullptr;
        owner = owner_ptr;
    }
};

// ============================================================================
// Test 1: Live PE64 Binary Audit (Stellaris v4.6.2 / 9281)
// ============================================================================
std::string find_stellaris_v462_exe() {
    const char* candidates[] = {
        "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
        "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    for (const char* p : candidates) {
        DWORD attr = GetFileAttributesA(p);
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            return p;
        }
    }
    return {};
}

void test_live_pe64_signatures() {
    std::printf("--- Test 1: Live PE64 12-Byte Signatures, .pdata & Stolen-Byte Audit ---\n");
    const S8DStormVisVerifyEntry* entries = nullptr;
    const size_t count = get_s8d_storm_vis_verify_table(&entries);
    check(count == 10 && entries != nullptr, "verify table has 10 entries");

    // Check internal non-overlap across all 10 entries
    bool no_internal_overlap = true;
    for (size_t i = 0; i < count; ++i) {
        check(entries[i].len == 12 && !entries[i].is_code_patch, entries[i].name);
        for (size_t j = i + 1; j < count; ++j) {
            if (entries[i].rva < entries[j].rva + 16u && entries[j].rva < entries[i].rva + 16u) {
                no_internal_overlap = false;
            }
        }
    }
    check(no_internal_overlap, "zero internal RVA or byte-range overlap among 10 S8D sites");

    const std::string exe_path = find_stellaris_v462_exe();
    if (exe_path.empty()) {
        std::printf("  [SKIP] Local Stellaris v4.6.2 binary not present on this machine.\n");
        return;
    }

    HANDLE hf = CreateFileA(exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    check(hf != INVALID_HANDLE_VALUE, "opened stellaris.exe");
    if (hf == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER fsz{};
    GetFileSizeEx(hf, &fsz);
    std::vector<uint8_t> raw(static_cast<size_t>(fsz.QuadPart));
    DWORD rd = 0;
    const bool read_ok = ReadFile(hf, raw.data(), static_cast<DWORD>(raw.size()), &rd, nullptr) != FALSE;
    CloseHandle(hf);
    check(read_ok && rd == raw.size(), "read stellaris.exe image");
    if (!read_ok) return;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->FileHeader.TimeDateStamp != 0x6B12A621u) {
        std::printf("  [SKIP] Found stellaris.exe with TimeDateStamp=0x%08x (not v4.6.2 0x6b12a621).\n",
                    nt->FileHeader.TimeDateStamp);
        return;
    }

    const IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
    const uint16_t nsecs = nt->FileHeader.NumberOfSections;

    auto rva_to_ptr = [&](uint32_t rva, size_t len) -> const uint8_t* {
        for (uint16_t s = 0; s < nsecs; ++s) {
            const uint32_t va  = secs[s].VirtualAddress;
            const uint32_t vsz = std::max<uint32_t>(secs[s].Misc.VirtualSize, secs[s].SizeOfRawData);
            if (rva >= va && rva + len <= va + vsz && (rva - va) + len <= secs[s].SizeOfRawData) {
                return raw.data() + secs[s].PointerToRawData + (rva - va);
            }
        }
        return nullptr;
    };

    // Load .pdata BeginAddress set
    const auto& pdir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const uint8_t* pdata_raw = rva_to_ptr(pdir.VirtualAddress, pdir.Size);
    check(pdata_raw != nullptr, ".pdata exception directory mapped");
    std::vector<uint32_t> pdata_starts;
    if (pdata_raw) {
        const size_t nrf = pdir.Size / 12u;
        pdata_starts.reserve(nrf);
        for (size_t i = 0; i < nrf; ++i) {
            uint32_t b = 0;
            std::memcpy(&b, pdata_raw + i * 12u, 4u);
            if (b != 0u) pdata_starts.push_back(b);
        }
        std::sort(pdata_starts.begin(), pdata_starts.end());
    }

    for (size_t i = 0; i < count; ++i) {
        const auto& e = entries[i];
        const uint8_t* code = rva_to_ptr(e.rva, 32u);
        check(code != nullptr, e.name);
        if (!code) continue;

        const bool sig_ok   = (std::memcmp(code, e.expected_bytes, e.len) == 0);
        const bool pdata_ok = std::binary_search(pdata_starts.begin(), pdata_starts.end(), e.rva);

        uint32_t stolen = 0;
        bool decode_ok  = true;
        bool no_shbr    = true;
        bool no_ret     = true;
        while (stolen < 5u) {
            const mts::DecodedInsn ins = mts::decode_x64_insn(code + stolen, 32u - stolen);
            if (!ins.valid || ins.len == 0u) {
                decode_ok = false;
                break;
            }
            if (ins.is_short_br) no_shbr = false;
            if (ins.is_ret)      no_ret  = false;
            stolen += ins.len;
        }

        char msg[160];
        std::snprintf(msg, sizeof(msg), "PE64 %s @ 0x%08x (sig=%d pdata=%d stolen=%u)",
                      e.name, e.rva, sig_ok ? 1 : 0, pdata_ok ? 1 : 0, stolen);
        check(sig_ok && pdata_ok && decode_ok && stolen >= 5u && no_shbr && no_ret, msg);
    }
}

// ============================================================================
// Test 2: Exact Fixed-Point Multiply & Coordinate Distance-Squared
// ============================================================================
int64_t ref_div100k(int64_t x) noexcept {
    int64_t hi = 0;
    (void)_mul128(x, 0x29f16b11c6d1e109LL, &hi);
    const int64_t s = hi >> 14;
    return s + static_cast<int64_t>(static_cast<uint64_t>(s) >> 63);
}

int64_t ref_fixed_mul_0x003aa8f0(int64_t a, int64_t b) noexcept {
    const uint64_t ua = static_cast<uint64_t>(a) + 0xb504f333ULL;
    const uint64_t ub = static_cast<uint64_t>(b) + 0xb504f333ULL;
    if (ua <= 0x16a09e666ULL && ub <= 0x16a09e666ULL) {
        return ref_div100k(static_cast<int64_t>(static_cast<uint64_t>(a) * static_cast<uint64_t>(b)));
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = ref_div100k(hi);
    const int64_t r  = static_cast<int64_t>(static_cast<uint64_t>(hi) - static_cast<uint64_t>(q) * 100000ULL);
    return static_cast<int64_t>(
        static_cast<uint64_t>(ref_div100k(static_cast<int64_t>(static_cast<uint64_t>(r) * static_cast<uint64_t>(lo)))) +
        static_cast<uint64_t>(q) * static_cast<uint64_t>(lo));
}

void test_fixed_point_math() {
    std::printf("--- Test 2: Fixed-Point Multiply & Distance-Squared Exactness ---\n");
    const int64_t edges[] = {
        0LL, 1LL, -1LL, 99999LL, -99999LL, 100000LL, -100000LL,
        50000000LL, -50000000LL, 0xb504f333LL, -0xb504f333LL,
        0xb504f334LL, -0xb504f334LL, 50000000000LL, -50000000000LL
    };
    bool edge_ok = true;
    for (int64_t a : edges) {
        for (int64_t b : edges) {
            if (s8d_fixed_mul_exact(a, b) != ref_fixed_mul_0x003aa8f0(a, b)) {
                edge_ok = false;
            }
            const int64_t d2_exp = static_cast<int64_t>(
                static_cast<uint64_t>(ref_fixed_mul_0x003aa8f0(a, a)) +
                static_cast<uint64_t>(ref_fixed_mul_0x003aa8f0(b, b)));
            if (s8d_coord_dist_sq_exact(a, b) != d2_exp) {
                edge_ok = false;
            }
        }
    }
    check(edge_ok, "fixed_mul & coord_dist_sq match 0x003aa8f0 across boundary grid");

    std::mt19937_64 rng(0x58D02026ULL);
    bool rand_ok = true;
    for (int i = 0; i < 25000; ++i) {
        const int64_t a = static_cast<int64_t>(rng() % 20000000000ULL) - 10000000000LL;
        const int64_t b = static_cast<int64_t>(rng() % 20000000000ULL) - 10000000000LL;
        if (s8d_fixed_mul_exact(a, b) != ref_fixed_mul_0x003aa8f0(a, b)) {
            rand_ok = false;
            break;
        }
    }
    check(rand_ok, "25,000 randomized fixed-point multiplications match bit-for-bit");
}

// ============================================================================
// Test 3: Cosmic Storm Managers (S8D1a / S8D1b / S8D1c) + VERIFY=1
// ============================================================================
std::atomic<uint32_t> g_mock_storm_orig_calls{0};
std::atomic<uint32_t> g_mock_field_orig_calls{0};
std::atomic<uint32_t> g_mock_after_orig_calls{0};

void __fastcall mock_orig_storm_mgr_daily(void* mgr) {
    g_mock_storm_orig_calls.fetch_add(1u, std::memory_order_relaxed);
    auto* mb = static_cast<uint8_t*>(mgr);
    const int32_t active = *reinterpret_cast<const int32_t*>(mb + s8d_rva::kStormMgrActiveCntOff);
    *reinterpret_cast<int32_t*>(mb + s8d_rva::kStormMgrTempCntOff) = active;
}
void __fastcall mock_orig_field_mgr_daily(void*) {
    g_mock_field_orig_calls.fetch_add(1u, std::memory_order_relaxed);
}
void __fastcall mock_orig_after_mgr_daily(void*) {
    g_mock_after_orig_calls.fetch_add(1u, std::memory_order_relaxed);
}

void test_storm_manager_fast_skips() {
    std::printf("--- Test 3: Cosmic Storm Manager Empty Skips & Active Delegation ---\n");
    uint8_t app[0x200]{};
    uint8_t gfx_root[0x100]{};
    uint8_t sub70[0x180]{};
    uint8_t gfx_storm_mgr[0x40]{};

    *reinterpret_cast<void**>(app + s8d_rva::kAppGfxRootOff)             = gfx_root;
    *reinterpret_cast<void**>(gfx_root + s8d_rva::kGfxRootSub70Off)      = sub70;
    *reinterpret_cast<void**>(sub70 + s8d_rva::kGfxSub70StormMgrOff)     = gfx_storm_mgr;
    *reinterpret_cast<int32_t*>(gfx_storm_mgr + s8d_rva::kGfxStormMgrCntOff) = 0;

    S8DTestEnv env{};
    env.app_ptr                    = app;
    env.verify_mode                = false;
    env.orig_storm_mgr_daily       = &mock_orig_storm_mgr_daily;
    env.orig_storm_field_daily     = &mock_orig_field_mgr_daily;
    env.orig_storm_aftermath_daily = &mock_orig_after_mgr_daily;
    configure_s8d_test_env(&env, 2u);
    reset_s8d_storm_vis_stats_for_test();
    g_mock_storm_orig_calls.store(0u);
    g_mock_field_orig_calls.store(0u);
    g_mock_after_orig_calls.store(0u);

    uint8_t storm_mgr[0x80]{};
    *reinterpret_cast<int32_t*>(storm_mgr + s8d_rva::kStormMgrActiveCntOff) = 0;
    *reinterpret_cast<int32_t*>(storm_mgr + s8d_rva::kStormMgrTempCntOff)   = 3; // stale temp count

    test_invoke_cosmic_storm_mgr_daily(storm_mgr);
    check(g_mock_storm_orig_calls.load() == 0u, "empty storm mgr skipped orig");
    check(*reinterpret_cast<int32_t*>(storm_mgr + s8d_rva::kStormMgrTempCntOff) == 0, "temp storm count cleared to 0");

    // Non-empty gfx_storm_mgr must delegate to orig so lingering visual storm fades out!
    *reinterpret_cast<int32_t*>(gfx_storm_mgr + s8d_rva::kGfxStormMgrCntOff) = 1;
    test_invoke_cosmic_storm_mgr_daily(storm_mgr);
    check(g_mock_storm_orig_calls.load() == 1u, "non-empty gfx_storm_mgr delegated to orig");

    // Active storm must delegate to orig (preserving 100% event/PRNG/sort order)
    *reinterpret_cast<int32_t*>(gfx_storm_mgr + s8d_rva::kGfxStormMgrCntOff) = 0;
    *reinterpret_cast<int32_t*>(storm_mgr + s8d_rva::kStormMgrActiveCntOff)  = 2;
    test_invoke_cosmic_storm_mgr_daily(storm_mgr);
    check(g_mock_storm_orig_calls.load() == 2u &&
          *reinterpret_cast<int32_t*>(storm_mgr + s8d_rva::kStormMgrTempCntOff) == 2,
          "active storm mgr delegated to orig");

    // Field & Aftermath managers
    uint8_t field_mgr[0x80]{};
    uint8_t after_mgr[0x80]{};
    test_invoke_storm_field_mgr_daily(field_mgr);
    test_invoke_storm_aftermath_mgr_daily(after_mgr);
    check(g_mock_field_orig_calls.load() == 0u && g_mock_after_orig_calls.load() == 0u,
          "empty field & aftermath managers skipped orig");

    *reinterpret_cast<int32_t*>(field_mgr + s8d_rva::kStormMgrActiveCntOff) = 1;
    *reinterpret_cast<int32_t*>(after_mgr + s8d_rva::kStormMgrActiveCntOff) = 4;
    test_invoke_storm_field_mgr_daily(field_mgr);
    test_invoke_storm_aftermath_mgr_daily(after_mgr);
    check(g_mock_field_orig_calls.load() == 1u && g_mock_after_orig_calls.load() == 1u,
          "active field & aftermath managers delegated to orig");

    // Shadow verification mode (MTS_S8_DAILY_VERIFY=1)
    env.verify_mode = true;
    configure_s8d_test_env(&env, 2u);
    reset_s8d_storm_vis_stats_for_test();
    *reinterpret_cast<int32_t*>(storm_mgr + s8d_rva::kStormMgrActiveCntOff) = 0;
    *reinterpret_cast<int32_t*>(storm_mgr + s8d_rva::kStormMgrTempCntOff)   = 5;
    *reinterpret_cast<int32_t*>(field_mgr + s8d_rva::kStormMgrActiveCntOff) = 0;
    *reinterpret_cast<int32_t*>(after_mgr + s8d_rva::kStormMgrActiveCntOff) = 0;
    test_invoke_cosmic_storm_mgr_daily(storm_mgr);
    test_invoke_storm_field_mgr_daily(field_mgr);
    test_invoke_storm_aftermath_mgr_daily(after_mgr);

    const S8DStormVisStats st = get_s8d_storm_vis_stats();
    check(st.verify_checks == 3u && st.verify_mismatches == 0u, "S8D1a/b/c shadow verifier: 3 checks, 0 mismatches");
}

// ============================================================================
// Test 4: Spatial Collect Systems In Radius (S8D1d 0x00768650) + VERIFY=1
// ============================================================================
struct SpatialTestHarness {
    uint8_t                  gs[0x600]{};
    MockEntityPool           gal_pool;
    MockGalObj               null_gal;
    std::vector<MockGalObj>  stars;
    std::vector<uint32_t>    sys_handles;
};

SpatialTestHarness* g_spatial_harness = nullptr;

struct TestPdxU32Arr {
    void*     vtable = nullptr;
    uint32_t* data   = nullptr;
    int32_t   cap    = 0;
    int32_t   size   = 0;
};

void __fastcall mock_pdx_insert_range_u32(void* arr_v, int32_t idx, const uint32_t* src, int32_t cnt) {
    if (!arr_v || cnt <= 0 || !src) return;
    auto* arr = static_cast<TestPdxU32Arr*>(arr_v);
    const int32_t need = idx + cnt;
    if (need > arr->cap) {
        const int32_t new_cap = std::max(need, arr->cap * 2 + 8);
        auto* buf = static_cast<uint32_t*>(std::malloc(static_cast<size_t>(new_cap) * sizeof(uint32_t)));
        if (arr->data && idx > 0) {
            std::memcpy(buf, arr->data, static_cast<size_t>(idx) * sizeof(uint32_t));
        }
        if (arr->data) std::free(arr->data);
        arr->data = buf;
        arr->cap  = new_cap;
    }
    std::memcpy(arr->data + idx, src, static_cast<size_t>(cnt) * sizeof(uint32_t));
    arr->size = need;
}

void __fastcall mock_orig_spatial_collect_0x00768650(void* spatial_subobj, const void* coord, int64_t radius_fp) {
    auto* sb = static_cast<uint8_t*>(spatial_subobj);
    const auto* cb = static_cast<const uint8_t*>(coord);
    const int64_t cx = *reinterpret_cast<const int64_t*>(cb + 0x08u);
    const int64_t cy = *reinterpret_cast<const int64_t*>(cb + 0x10u);
    *reinterpret_cast<int64_t*>(sb + s8d_rva::kSpatialCoordXOff)    = cx;
    *reinterpret_cast<int64_t*>(sb + s8d_rva::kSpatialCoordYOff)    = cy;
    *reinterpret_cast<int64_t*>(sb + s8d_rva::kSpatialCoordZOff)    = *reinterpret_cast<const int64_t*>(cb + 0x18u);
    *reinterpret_cast<uint32_t*>(sb + s8d_rva::kSpatialCoordU32Off) = *reinterpret_cast<const uint32_t*>(cb + 0x20u);
    sb[s8d_rva::kSpatialCoordB0Off]                                 = cb[0x24u];
    sb[s8d_rva::kSpatialCoordB1Off]                                 = cb[0x25u];
    *reinterpret_cast<int64_t*>(sb + s8d_rva::kSpatialRadiusOff)    = radius_fp;

    const int64_t r_sq = ref_fixed_mul_0x003aa8f0(radius_fp, radius_fp);
    auto* arr = reinterpret_cast<TestPdxU32Arr*>(sb + s8d_rva::kSpatialSysArrOff);
    std::vector<uint32_t> vec;
    if (arr->size > 0 && arr->data) vec.assign(arr->data, arr->data + arr->size);

    for (uint32_t h : g_spatial_harness->sys_handles) {
        const uint32_t idx = h & 0x00FFFFFFu;
        const MockGalObj* ent = &g_spatial_harness->null_gal;
        if (idx < g_spatial_harness->gal_pool.slots.size() && g_spatial_harness->gal_pool.slots[idx].ptr) {
            auto* cand = reinterpret_cast<const MockGalObj*>(g_spatial_harness->gal_pool.slots[idx].ptr);
            if (*reinterpret_cast<const uint32_t*>(cand->raw + s8d_rva::kGalObjHandleOff) == h) {
                ent = cand;
            }
        }
        const int64_t sx = *reinterpret_cast<const int64_t*>(ent->raw + s8d_rva::kGalObjCoordObjOff + 0x08u);
        const int64_t sy = *reinterpret_cast<const int64_t*>(ent->raw + s8d_rva::kGalObjCoordObjOff + 0x10u);
        const int64_t dx = sx - cx;
        const int64_t dy = sy - cy;
        const int64_t d2 = ref_fixed_mul_0x003aa8f0(dx, dx) + ref_fixed_mul_0x003aa8f0(dy, dy);
        if (d2 < r_sq) {
            const uint32_t actual_h = *reinterpret_cast<const uint32_t*>(ent->raw + s8d_rva::kGalObjHandleOff);
            if (std::find(vec.begin(), vec.end(), actual_h) == vec.end()) {
                vec.push_back(actual_h);
            }
        }
    }

    arr->size = 0;
    if (!vec.empty()) {
        mock_pdx_insert_range_u32(arr, 0, vec.data(), static_cast<int32_t>(vec.size()));
    }
}

void test_spatial_collect_radius() {
    std::printf("--- Test 4: S8D1d Spatial Collect Systems In Radius (Sparse Pool + BBox + VERIFY=1) ---\n");
    SpatialTestHarness h{};
    g_spatial_harness = &h;
    // Sparse CEntityPool: 300 placed stars, but pool slot indices reach 1020 (Lessons Learned #4)!
    h.gal_pool.init(1050u, 1024);
    h.null_gal.init(0xFFFFFFFFu, false, 99999999LL, 99999999LL);
    h.stars.resize(300);

    std::mt19937_64 rng(0xC0541C570ULL);
    for (size_t i = 0; i < h.stars.size(); ++i) {
        const uint32_t sparse_idx = static_cast<uint32_t>(i * 3u + 15u); // reaches 912+
        const uint32_t handle = (0x03u << 24) | sparse_idx;
        int64_t x = static_cast<int64_t>(rng() % 80000000ULL) - 40000000LL;
        int64_t y = static_cast<int64_t>(rng() % 80000000ULL) - 40000000LL;
        // Inject exact boundary test stars around (1000000, -2000000) with radius 5000000 (50.0)
        if (i == 10) { x = 1000000LL + 5000000LL; y = -2000000LL; }       // |dx| == r, dy == 0 -> dist_sq == r_sq (excluded!)
        if (i == 11) { x = 1000000LL + 5000001LL; y = -2000000LL; }       // |dx| == r + 1 -> bbox excluded!
        if (i == 12) { x = 1000000LL + 4999990LL; y = -2000000LL; }       // strictly inside!
        if (i == 299) {
            const uint32_t high_h = (0x07u << 24) | 1020u;
            h.stars[i].init(high_h, true, 1000000LL, -2000000LL);
            h.gal_pool.bind(1020u, h.stars[i].raw);
            h.sys_handles.push_back(high_h);
            continue;
        }
        h.stars[i].init(handle, true, x, y);
        h.gal_pool.bind(sparse_idx, h.stars[i].raw);
        h.sys_handles.push_back(handle);
    }

    *reinterpret_cast<int32_t*>(h.gs + s8d_rva::kGameStateDateTicksOff) = 12340;
    *reinterpret_cast<uint32_t**>(h.gs + s8d_rva::kGameStateSysDataOff) = h.sys_handles.data();
    *reinterpret_cast<int32_t*>(h.gs + s8d_rva::kGameStateSysCntOff)    = static_cast<int32_t>(h.sys_handles.size());

    S8DTestEnv env{};
    env.game_state_ptr         = h.gs;
    env.gal_obj_pool_ptr       = h.gal_pool.raw;
    env.null_gal_obj_ptr       = h.null_gal.raw;
    env.verify_mode            = true;
    env.orig_spatial_collect   = &mock_orig_spatial_collect_0x00768650;
    env.fn_pdx_insert_range_u32= &mock_pdx_insert_range_u32;
    configure_s8d_test_env(&env, 2u);
    reset_s8d_storm_vis_stats_for_test();

    uint8_t spatial_obj[0x180]{};
    auto* arr = reinterpret_cast<TestPdxU32Arr*>(spatial_obj + s8d_rva::kSpatialSysArrOff);
    // Seed with 1 pre-existing handle to verify exact preservation + dedup
    const uint32_t seed_h = h.sys_handles[12];
    mock_pdx_insert_range_u32(arr, 0, &seed_h, 1);

    uint8_t coord[0x30]{};
    *reinterpret_cast<int64_t*>(coord + 0x08u)  = 1000000LL;
    *reinterpret_cast<int64_t*>(coord + 0x10u)  = -2000000LL;
    *reinterpret_cast<int64_t*>(coord + 0x18u)  = 77LL;
    *reinterpret_cast<uint32_t*>(coord + 0x20u) = 0xABCD1234u;
    coord[0x24u] = 1u;
    coord[0x25u] = 2u;

    test_invoke_spatial_collect_radius(spatial_obj, coord, 5000000LL);
    test_invoke_spatial_collect_radius(spatial_obj, coord, 12000000LL);
    test_invoke_spatial_collect_radius(spatial_obj, coord, 0LL);

    const S8DStormVisStats st = get_s8d_storm_vis_stats();
    check(st.spatial_radius_fast == 3u && st.spatial_radius_fallbacks == 0u, "S8D1d took fast path on all 3 queries");
    check(st.star_coord_cache_refreshes == 1u, "S8D1d built star coordinate snapshot once for the tick");
    check(st.spatial_radius_bbox_rejects > 200u, "S8D1d bounding-box pre-filter rejected out-of-box stars");
    check(st.verify_checks == 3u && st.verify_mismatches == 0u, "S8D1d shadow verifier: 3 checks, 0 mismatches");
    check(*reinterpret_cast<uint32_t*>(spatial_obj + s8d_rva::kSpatialCoordU32Off) == 0xABCD1234u &&
          spatial_obj[s8d_rva::kSpatialCoordB0Off] == 1u &&
          spatial_obj[s8d_rva::kSpatialCoordB1Off] == 2u,
          "S8D1d copied full CCoordinate metadata bytes into spatial_subobj");

    if (arr->data) std::free(arr->data);
    g_spatial_harness = nullptr;
}

// ============================================================================
// Test 5: S8D1e CCountryBorders::GetBorderDistanceInHops (0x00bbb8c0) + VERIFY=1
// ============================================================================
struct BorderTestGalaxy {
    static constexpr int32_t kNumSys = 80;
    uint8_t                  gs[0x600]{};
    MockEntityPool           gal_pool;
    MockGalObj               null_gal;
    MockEntityPool           bp_pool;
    MockBypass               null_bp;
    std::vector<MockGalObj>  systems;
    std::vector<uint32_t>    sys_handles;
    std::vector<MockBypass>  bypasses;
    std::vector<uint32_t>    all_bp_handles;

    // CTriangularMatrix<uint16_t> at 0x02a7dac8
    uint8_t                  hop_mat_raw[0x40]{};
    std::vector<uint16_t>    hop_values;
    std::vector<uint32_t>    hop_row_offsets;

    void build() {
        gal_pool.init(128u, kNumSys - 1);
        null_gal.init(0xFFFFFFFFu, false, 0, 0);
        bp_pool.init(64u, 32);
        null_bp.init(0xFFFFFFFFu, false, 0xFFFFFFFFu);

        systems.resize(kNumSys);
        sys_handles.resize(kNumSys);
        for (int32_t i = 0; i < kNumSys; ++i) {
            const uint32_t h = (0x01u << 24) | static_cast<uint32_t>(i);
            systems[i].init(h, true, i * 100000LL, 0);
            sys_handles[i] = h;
            gal_pool.bind(static_cast<uint32_t>(i), systems[i].raw);
        }

        auto add_undirected_hyperlane = [&](int32_t a, int32_t b) {
            MockHyperlane ha{}, hb{};
            ha.set_target(sys_handles[b]);
            hb.set_target(sys_handles[a]);
            systems[a].hyperlanes.push_back(ha);
            systems[b].hyperlanes.push_back(hb);
        };

        // Component 1: Main galaxy chain 0..69 + shortcuts (5->20, 15->45, 30->60)
        for (int32_t i = 0; i < 69; ++i) add_undirected_hyperlane(i, i + 1);
        add_undirected_hyperlane(5, 20);
        add_undirected_hyperlane(15, 45);
        add_undirected_hyperlane(30, 60);

        // Component 2: Disconnected cluster 70..79 (L-Cluster style!)
        for (int32_t i = 70; i < 79; ++i) add_undirected_hyperlane(i, i + 1);

        // Create 6 bypasses:
        //   bp 0 (sys 2)  <-> bp 1 (sys 55)  (wormhole shortcut across main galaxy)
        //   bp 2 (sys 10) <-> bp 3 (sys 72)  (L-Gate connecting main galaxy to disconnected cluster 70..79!)
        //   bp 4 (sys 25) <-> bp 5 (sys 65)  (hyper-relay / gateway)
        bypasses.resize(6);
        const int32_t bp_sys[6] = { 2, 55, 10, 72, 25, 65 };
        for (int i = 0; i < 6; ++i) {
            const uint32_t bph = (0x02u << 24) | static_cast<uint32_t>(i);
            bypasses[i].init(bph, true, sys_handles[bp_sys[i]]);
            systems[bp_sys[i]].bypasses.push_back(bph);
            all_bp_handles.push_back(bph);
            bp_pool.bind(static_cast<uint32_t>(i), bypasses[i].raw);
        }
        bypasses[0].conns = { all_bp_handles[1] };
        bypasses[1].conns = { all_bp_handles[0] };
        bypasses[2].conns = { all_bp_handles[3] };
        bypasses[3].conns = { all_bp_handles[2] };
        bypasses[4].conns = { all_bp_handles[5] };
        bypasses[5].conns = { all_bp_handles[4] };
        for (auto& bp : bypasses) bp.sync_conns();
        for (auto& s : systems)   s.sync_arrays();

        // Populate exact all-pairs hyperlane hop matrix (upper triangular, matching 0x00b4fc00)
        hop_row_offsets.resize(kNumSys - 1);
        uint32_t cur_off = 0;
        for (int32_t i = 0; i < kNumSys - 1; ++i) {
            hop_row_offsets[i] = cur_off;
            cur_off += static_cast<uint32_t>(kNumSys - 1 - i);
        }
        hop_values.assign(cur_off, 0xFFFFu);

        for (int32_t src = 0; src < kNumSys; ++src) {
            std::vector<uint16_t> dist(kNumSys, 0xFFFFu);
            std::queue<int32_t> q;
            dist[src] = 0u;
            q.push(src);
            while (!q.empty()) {
                const int32_t u = q.front();
                q.pop();
                for (const auto& hl : systems[u].hyperlanes) {
                    const int32_t v = static_cast<int32_t>(
                        *reinterpret_cast<const uint32_t*>(hl.raw + s8d_rva::kHyperlaneTargetOff) & 0x00FFFFFFu);
                    if (dist[v] == 0xFFFFu) {
                        dist[v] = static_cast<uint16_t>(dist[u] + 1u);
                        q.push(v);
                    }
                }
            }
            for (int32_t dst = src + 1; dst < kNumSys; ++dst) {
                hop_values[hop_row_offsets[src] + static_cast<uint32_t>(dst - 1 - src)] = dist[dst];
            }
        }

        std::memset(hop_mat_raw, 0, sizeof(hop_mat_raw));
        *reinterpret_cast<uint16_t**>(hop_mat_raw + s8d_rva::kTriMatValuesDataOff) = hop_values.data();
        *reinterpret_cast<int32_t*>(hop_mat_raw + s8d_rva::kTriMatValuesSizeOff)   = static_cast<int32_t>(hop_values.size());
        *reinterpret_cast<uint32_t**>(hop_mat_raw + s8d_rva::kTriMatRowOffDataOff) = hop_row_offsets.data();
        *reinterpret_cast<int32_t*>(hop_mat_raw + s8d_rva::kTriMatRowOffSizeOff)   = static_cast<int32_t>(hop_row_offsets.size());

        *reinterpret_cast<int32_t*>(gs + s8d_rva::kGameStateDateTicksOff)  = 500;
        *reinterpret_cast<uint32_t**>(gs + s8d_rva::kGameStateSysDataOff)  = sys_handles.data();
        *reinterpret_cast<int32_t*>(gs + s8d_rva::kGameStateSysCntOff)     = kNumSys;
        *reinterpret_cast<uint32_t**>(gs + s8d_rva::kGameStateAllBpDataOff)= all_bp_handles.data();
        *reinterpret_cast<int32_t*>(gs + s8d_rva::kGameStateAllBpCntOff)   = static_cast<int32_t>(all_bp_handles.size());
    }
};

BorderTestGalaxy* g_border_gal = nullptr;

// Exact pair-by-pair reference oracle of 0x00bbb8c0 (storm_chained.asm lines 5-180)
int32_t __fastcall mock_orig_get_border_hops_0x00bbb8c0(void* borders_v, void* target_v, void*, uint8_t mode_flag) {
    if (mode_flag != 0u) return 77777; // sentinel for mode_flag == 1 delegation test
    const auto* bb = static_cast<const uint8_t*>(borders_v);
    const auto* country = *reinterpret_cast<const uint8_t* const*>(bb + s8d_rva::kBordersCountryPtrOff);
    const uint32_t* list1 = *reinterpret_cast<const uint32_t* const*>(bb + s8d_rva::kBordersList1DataOff);
    const int32_t   cnt1  = *reinterpret_cast<const int32_t*>(bb + s8d_rva::kBordersList1CntOff);
    const uint32_t* list2 = *reinterpret_cast<const uint32_t* const*>(bb + s8d_rva::kBordersList2DataOff);
    const int32_t   cnt2  = *reinterpret_cast<const int32_t*>(bb + s8d_rva::kBordersList2CntOff);

    int32_t best = INT32_MAX;
    const auto* target = static_cast<const uint8_t*>(target_v);
    const auto eval_one_source = [&](uint32_t sh) {
        const uint32_t sidx = sh & 0x00FFFFFFu;
        const uint8_t* src = g_border_gal->null_gal.raw;
        if (sidx < g_border_gal->gal_pool.slots.size() && g_border_gal->gal_pool.slots[sidx].ptr) {
            auto* cand = static_cast<const uint8_t*>(g_border_gal->gal_pool.slots[sidx].ptr);
            if (*reinterpret_cast<const uint32_t*>(cand + s8d_rva::kGalObjHandleOff) == sh) src = cand;
        }
        auto is_valid = [](const uint8_t* obj) -> bool {
            if (!obj) return false;
            auto* vt = *reinterpret_cast<void* const* const*>(obj);
            return vt && vt[1] && reinterpret_cast<uint8_t(__fastcall*)(const void*)>(vt[1])(obj) != 0u;
        };
        uint16_t cand_hops = 0xFFFFu;
        if (*reinterpret_cast<const int32_t*>(g_border_gal->hop_mat_raw + s8d_rva::kTriMatValuesSizeOff) > 0 &&
            is_valid(src) && is_valid(target)) {
            if (src == target) {
                cand_hops = 0u;
            } else {
                const bool can_bp = is_valid(country + s8d_rva::kCountryIface18Off);
                const int32_t ub_cnt = *reinterpret_cast<const int32_t*>(country + s8d_rva::kCountryUsableBpCntOff);
                const uint32_t* ub_arr = *reinterpret_cast<const uint32_t* const*>(country + s8d_rva::kCountryUsableBpDataOff);
                const int32_t u0 = static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(src + s8d_rva::kGalObjHandleOff) & 0x00FFFFFFu);
                const int32_t t0 = static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(target + s8d_rva::kGalObjHandleOff) & 0x00FFFFFFu);

                if (can_bp && ub_cnt > 0 && ub_arr) {
                    // Single-source BFS on (hyperlanes U usable_bypasses) matching 0x0083cc10
                    std::vector<uint32_t> ub_vec(ub_arr, ub_arr + ub_cnt);
                    std::vector<uint16_t> d(BorderTestGalaxy::kNumSys, 0xFFFFu);
                    std::queue<int32_t> q;
                    d[u0] = 0u;
                    q.push(u0);
                    while (!q.empty()) {
                        const int32_t u = q.front();
                        q.pop();
                        if (u == t0) break;
                        for (const auto& hl : g_border_gal->systems[u].hyperlanes) {
                            const int32_t v = static_cast<int32_t>(
                                *reinterpret_cast<const uint32_t*>(hl.raw + s8d_rva::kHyperlaneTargetOff) & 0x00FFFFFFu);
                            if (d[v] == 0xFFFFu) {
                                d[v] = static_cast<uint16_t>(d[u] + 1u);
                                q.push(v);
                            }
                        }
                        for (uint32_t bph : g_border_gal->systems[u].bypasses) {
                            if (std::find(ub_vec.begin(), ub_vec.end(), bph) == ub_vec.end()) continue;
                            const auto& bp = g_border_gal->bypasses[bph & 0x00FFFFFFu];
                            for (uint32_t dst_bph : bp.conns) {
                                if (std::find(ub_vec.begin(), ub_vec.end(), dst_bph) == ub_vec.end()) continue;
                                const auto& dbp = g_border_gal->bypasses[dst_bph & 0x00FFFFFFu];
                                const int32_t v = static_cast<int32_t>(
                                    *reinterpret_cast<const uint32_t*>(dbp.raw + s8d_rva::kBypassSystemOff) & 0x00FFFFFFu);
                                if (d[v] == 0xFFFFu) {
                                    d[v] = static_cast<uint16_t>(d[u] + 1u);
                                    q.push(v);
                                }
                            }
                        }
                    }
                    cand_hops = d[t0];
                }

                if (cand_hops == 0xFFFFu) {
                    const int32_t lo = std::min(u0, t0);
                    const int32_t hi = std::max(u0, t0);
                    cand_hops = g_border_gal->hop_values[g_border_gal->hop_row_offsets[lo] + static_cast<uint32_t>(hi - 1 - lo)];
                }
            }
        }
        if (static_cast<int32_t>(cand_hops) < best) best = static_cast<int32_t>(cand_hops);
    };

    for (int32_t i = 0; i < cnt1; ++i) eval_one_source(list1[i]);
    for (int32_t i = 0; i < cnt2; ++i) eval_one_source(list2[i]);
    return best;
}

void test_border_distance_in_hops() {
    std::printf("--- Test 5: S8D1e CCountryBorders::GetBorderDistanceInHops (Multi-Source CSR BFS + VERIFY=1) ---\n");
    BorderTestGalaxy gal{};
    gal.build();
    g_border_gal = &gal;

    S8DTestEnv env{};
    env.game_state_ptr        = gal.gs;
    env.gal_obj_pool_ptr      = gal.gal_pool.raw;
    env.null_gal_obj_ptr      = gal.null_gal.raw;
    env.bypass_pool_ptr       = gal.bp_pool.raw;
    env.null_bypass_ptr       = gal.null_bp.raw;
    env.global_hop_matrix_ptr = gal.hop_mat_raw;
    env.verify_mode           = true;
    env.orig_get_border_hops  = &mock_orig_get_border_hops_0x00bbb8c0;
    configure_s8d_test_env(&env, 4u);
    reset_s8d_storm_vis_stats_for_test();

    // Country 0: Empty borders -> INT32_MAX
    MockCountry c_empty{};
    c_empty.init((1u << 24) | 0u, true);
    c_empty.sync_arrays();
    check(test_invoke_get_border_distance_in_hops(c_empty.borders_ptr(), gal.systems[5].raw, nullptr, 0u) == INT32_MAX,
          "empty borders (both list1 & list2 empty) returns INT32_MAX");

    // Country 1: 0 usable bypasses, owned systems in BOTH list1 ({0, 1}) AND list2 ({40})!
    MockCountry c_nobp{};
    c_nobp.init((1u << 24) | 1u, true);
    c_nobp.border_list1 = { gal.sys_handles[0], gal.sys_handles[1] };
    c_nobp.border_list2 = { gal.sys_handles[40] };
    c_nobp.sync_arrays();

    bool nobp_ok = true;
    for (int32_t t = 0; t < BorderTestGalaxy::kNumSys; ++t) {
        const int32_t ans = test_invoke_get_border_distance_in_hops(
            c_nobp.borders_ptr(), gal.systems[t].raw, nullptr, 0u);
        const int32_t exp = mock_orig_get_border_hops_0x00bbb8c0(
            c_nobp.borders_ptr(), gal.systems[t].raw, nullptr, 0u);
        if (ans != exp) nobp_ok = false;
    }
    check(nobp_ok, "0-bypass dual-list (list1 + list2) matches vanilla across all 80 systems");

    // Country 2: Active wormhole + L-Gate usable bypasses (bp 0..3), unlocking 1-hop to sys 55 and disconnected cluster 70..79!
    MockCountry c_bp{};
    c_bp.init((1u << 24) | 2u, true);
    c_bp.border_list1    = { gal.sys_handles[2], 0xDEADBEEFu }; // includes 1 stale/invalid handle!
    c_bp.border_list2    = { gal.sys_handles[9] };
    c_bp.usable_bypasses = { gal.all_bp_handles[0], gal.all_bp_handles[1], gal.all_bp_handles[2], gal.all_bp_handles[3] };
    c_bp.sync_arrays();

    bool bp_ok = true;
    for (int32_t t = 0; t < BorderTestGalaxy::kNumSys; ++t) {
        const int32_t ans = test_invoke_get_border_distance_in_hops(
            c_bp.borders_ptr(), gal.systems[t].raw, nullptr, 0u);
        const int32_t exp = mock_orig_get_border_hops_0x00bbb8c0(
            c_bp.borders_ptr(), gal.systems[t].raw, nullptr, 0u);
        if (ans != exp) bp_ok = false;
    }
    check(bp_ok, "usable-bypass + L-Gate + stale-handle dual-list matches vanilla across all 80 systems");
    check(test_invoke_get_border_distance_in_hops(c_bp.borders_ptr(), gal.systems[55].raw, nullptr, 0u) == 1,
          "wormhole 2 -> 55 gives exact 1 hop");
    check(test_invoke_get_border_distance_in_hops(c_bp.borders_ptr(), gal.systems[72].raw, nullptr, 0u) == 2,
          "9 -> 10 -> L-Gate -> 72 gives exact 2 hops into L-Cluster");

    // Country 3: All sources invalid -> 0xFFFF; invalid target -> 0xFFFF; mode_flag == 1 -> orig
    MockCountry c_all_inv{};
    c_all_inv.init((1u << 24) | 3u, true);
    c_all_inv.border_list2 = { 0xBAD00001u, 0xBAD00002u }; // list1 empty, list2 all invalid
    c_all_inv.sync_arrays();
    check(test_invoke_get_border_distance_in_hops(c_all_inv.borders_ptr(), gal.systems[10].raw, nullptr, 0u) == 0xFFFF,
          "all-invalid sources returns 0xFFFF");
    check(test_invoke_get_border_distance_in_hops(c_bp.borders_ptr(), gal.null_gal.raw, nullptr, 0u) == 0xFFFF,
          "invalid target returns 0xFFFF");
    check(test_invoke_get_border_distance_in_hops(c_bp.borders_ptr(), gal.systems[10].raw, nullptr, 1u) == 77777,
          "mode_flag == 1 delegates directly to orig_get_border_hops");

    const S8DStormVisStats st = get_s8d_storm_vis_stats();
    check(st.verify_mismatches == 0u && st.verify_checks >= 160u,
          "S8D1e shadow verifier: 160+ checks, 0 mismatches");
    check(st.border_hops_table_builds == 3u && st.border_hops_tls_hits >= 150u,
          "S8D1e built 3 Multi-Source tables and served 150+ O(1) TLS ring hits");

    // Multi-threaded concurrent query stress (6 threads hammering c_nobp & c_bp without verify_mode)
    env.verify_mode = false;
    configure_s8d_test_env(&env, 4u);
    std::atomic<bool> mt_ok{true};
    std::vector<std::thread> threads;
    for (int tid = 0; tid < 6; ++tid) {
        threads.emplace_back([&, tid]() {
            for (int iter = 0; iter < 50; ++iter) {
                const int32_t t = (iter * 7 + tid * 13) % BorderTestGalaxy::kNumSys;
                const int32_t a1 = test_invoke_get_border_distance_in_hops(c_nobp.borders_ptr(), gal.systems[t].raw, nullptr, 0u);
                const int32_t e1 = mock_orig_get_border_hops_0x00bbb8c0(c_nobp.borders_ptr(), gal.systems[t].raw, nullptr, 0u);
                const int32_t a2 = test_invoke_get_border_distance_in_hops(c_bp.borders_ptr(), gal.systems[t].raw, nullptr, 0u);
                const int32_t e2 = mock_orig_get_border_hops_0x00bbb8c0(c_bp.borders_ptr(), gal.systems[t].raw, nullptr, 0u);
                if (a1 != e1 || a2 != e2) {
                    mt_ok.store(false, std::memory_order_relaxed);
                    break;
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    check(mt_ok.load(), "6-thread concurrent S8D1e Multi-Source query stress passed with 0 races");

    g_border_gal = nullptr;
}

// ============================================================================
// Test 6 & 7: Pass 5 & Pass 6 Parallel Dispatch, LPT & CPU Topology Planner
// ============================================================================
struct MockPdxPtrArr {
    void*  vtable = nullptr;
    void** data   = nullptr;
    int32_t cap   = 0;
    int32_t size  = 0;
};

thread_local uint8_t t_mock_logger_tls[0x40]{};
uint8_t* __fastcall mock_logger_get() { return t_mock_logger_tls; }
uint8_t* __fastcall mock_tls_slot_get(void*) { return t_mock_logger_tls; }

BorderTestGalaxy* g_pass5_gal = nullptr;
std::atomic<uint32_t> g_pass5_vanilla_calls{0};

void __fastcall mock_country_pass5_0x0082a640(void* country_v) {
    g_pass5_vanilla_calls.fetch_add(1u, std::memory_order_relaxed);
    auto* cb = static_cast<uint8_t*>(country_v);
    const uint8_t* access = *reinterpret_cast<const uint8_t* const*>(cb + s8d_rva::kCountryBpAccessDataOff);
    const int32_t  alen   = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryBpAccessCntOff);

    // Find owning MockCountry from pointer offset (raw is first member of MockCountry!)
    auto* mc = reinterpret_cast<MockCountry*>(cb);
    std::vector<uint32_t> fresh;
    for (uint32_t bph : g_pass5_gal->all_bp_handles) {
        const uint32_t idx = bph & 0x00FFFFFFu;
        const auto& bp = g_pass5_gal->bypasses[idx];
        auto* vt = *reinterpret_cast<void* const* const*>(bp.raw);
        if (!vt || vt[1] != reinterpret_cast<void*>(&mock_is_valid_true)) continue;
        if (static_cast<int32_t>(idx) < alen && access && access[idx] != 0u) {
            fresh.push_back(bph);
        }
    }
    std::sort(fresh.begin(), fresh.end());
    mc->usable_bypasses = fresh;
    mc->sync_arrays();
    *reinterpret_cast<int32_t*>(cb + s8d_rva::kCountryTempUsableBpCntOff) = 0;
}

struct Pass6Record {
    std::atomic<uint32_t> calls{0};
    std::atomic<int32_t>  seen_tls_idx{-1};
    std::atomic<uint32_t> seen_rng0{0};
};

Pass6Record g_pass6_records[64]{};
MockCountry* g_pass6_base = nullptr;

void __fastcall mock_country_pass6_0x007c1910(void* country_v, const uint32_t* rng_tbl, int64_t /*idx*/) {
    auto* mc = reinterpret_cast<MockCountry*>(country_v);
    const size_t slot = static_cast<size_t>(mc - g_pass6_base);
    const int32_t tls_i = *reinterpret_cast<const int32_t*>(t_mock_logger_tls + 0x10u);
    g_pass6_records[slot].calls.fetch_add(1u, std::memory_order_relaxed);
    g_pass6_records[slot].seen_tls_idx.store(tls_i, std::memory_order_relaxed);
    g_pass6_records[slot].seen_rng0.store(rng_tbl ? rng_tbl[0] : 0u, std::memory_order_relaxed);
}

void test_pass5_and_pass6_dispatch_and_topology() {
    std::printf("--- Test 6 & 7: Pass 5 & Pass 6 Parallel LPT Dispatch & Topology Planner ---\n");

    // 1. CPU Topology Planner across all 3 CPU classes (Lessons Learned #5)
    {
        mts::MtContext x3d_dual{};
        x3d_dual.physical_cores       = 16u;
        x3d_dual.logical_processors   = 32u;
        x3d_dual.is_amd_cpu           = true;
        x3d_dual.is_asymmetric_vcache = true;
        x3d_dual.vcache_ccd_mask      = 0x0000FFFFULL; // 8C/16T CCD0
        x3d_dual.other_ccd_mask       = 0xFFFF0000ULL; // 8C/16T CCD1
        const auto p_x3d = s8d_plan_worker_topology(x3d_dual, 0);
        check(p_x3d.affinity_mask == 0x0000FFFFULL && p_x3d.total_threads == 8u,
              "9950X3D asymmetric V-Cache pins workers strictly to CCD0 (8 threads)");

        mts::MtContext sym_dual{};
        sym_dual.physical_cores       = 12u;
        sym_dual.logical_processors   = 24u;
        sym_dual.is_amd_cpu           = true;
        sym_dual.is_asymmetric_vcache = false;
        sym_dual.vcache_ccd_mask      = 0x000FFFULL; // 6C/12T CCD0
        sym_dual.other_ccd_mask       = 0xFFF000ULL; // 6C/12T CCD1
        const auto p_sym = s8d_plan_worker_topology(sym_dual, 0);
        check(p_sym.affinity_mask == 0xFFFFFFULL && p_sym.total_threads == 12u,
              "9900X symmetric Dual-CCD utilizes both CCDs (12 threads, zero single-CCD starvation)");

        mts::MtContext single_ccd{};
        single_ccd.physical_cores       = 8u;
        single_ccd.logical_processors   = 16u;
        single_ccd.is_amd_cpu           = true;
        single_ccd.is_asymmetric_vcache = false;
        single_ccd.vcache_ccd_mask      = 0xFFFFULL;
        single_ccd.other_ccd_mask       = 0ULL;
        const auto p_sng = s8d_plan_worker_topology(single_ccd, 0);
        check(p_sng.affinity_mask == 0xFFFFULL && p_sng.total_threads == 8u,
              "9800X3D single-CCD keeps 8 physical-core threads on CCD0");
    }

    // 2. Pure LPT ordering check
    {
        const uint32_t weights[8] = { 0u, 25u, 0u, 800u, 120u, 0u, 800u, 5u };
        std::vector<int32_t> order;
        size_t nz = 0;
        s8d_build_pass6_lpt_order_pure(weights, 10, 18, order, &nz);
        const std::vector<int32_t> expected = { 13, 16, 14, 11, 17, 10, 12, 15 };
        check(nz == 5u && order == expected, "Pass 6 LPT ordering sorts heavy->light with stable index tie-breaking");
    }

    // 3. Worker pool stress test
    check(run_s8d_worker_pool_selftest(6u, 40u, 200u), "S8DDailyWorkerPool 6-thread x 40-batch stress test passed");

    // 4. Pass 5 & Pass 6 end-to-end dispatch
    BorderTestGalaxy gal{};
    gal.build();
    // Reverse gs->all_bp_handles order so unsorted galaxy array tests pre-sorting!
    std::reverse(gal.all_bp_handles.begin(), gal.all_bp_handles.end());
    g_pass5_gal = &gal;

    std::vector<MockCountry> countries(48);
    std::vector<void*>       country_ptrs(48);
    for (size_t i = 0; i < countries.size(); ++i) {
        countries[i].init((1u << 24) | static_cast<uint32_t>(i), true);
        if (i % 4 == 0) {
            // Primitive: 0 access, 0 usable
        } else if (i % 4 == 1 || i % 4 == 2) {
            // Unchanged empire: access to bp 0 & bp 3, usable already sorted {bp0, bp3}
            countries[i].bp_access.assign(6, 0u);
            countries[i].bp_access[0] = 1u;
            countries[i].bp_access[3] = 1u;
            const uint32_t b0 = (0x02u << 24) | 0u;
            const uint32_t b3 = (0x02u << 24) | 3u;
            countries[i].usable_bypasses = { b0, b3 };
            countries[i].colonies.assign(i + 1u, 0u);
        } else {
            // Changed empire: newly gained access to bp 5!
            countries[i].bp_access.assign(6, 0u);
            countries[i].bp_access[0] = 1u;
            countries[i].bp_access[5] = 1u;
            countries[i].usable_bypasses = { (0x02u << 24) | 0u }; // missing bp 5 -> must call vanilla!
            countries[i].colonies.assign(40u, 0u);
        }
        countries[i].sync_arrays();
        country_ptrs[i] = countries[i].raw;
    }

    uint8_t dummy_logger_obj[16]{};
    S8DTestEnv env{};
    env.game_state_ptr       = gal.gs;
    env.bypass_pool_ptr      = gal.bp_pool.raw;
    env.null_bypass_ptr      = gal.null_bp.raw;
    env.logger_singleton_obj = dummy_logger_obj;
    env.verify_mode          = false;
    env.fn_logger_get        = &mock_logger_get;
    env.fn_tls_slot          = &mock_tls_slot_get;
    env.fn_country_pass5     = &mock_country_pass5_0x0082a640;
    env.fn_country_pass6     = &mock_country_pass6_0x007c1910;
    configure_s8d_test_env(&env, 4u);
    reset_s8d_storm_vis_stats_for_test();
    g_pass5_vanilla_calls.store(0u);

    uint8_t range_ctx[0x24]{};
    *reinterpret_cast<int32_t*>(range_ctx + 0x0cu) = 0;
    *reinterpret_cast<int32_t*>(range_ctx + 0x10u) = 48;
    *reinterpret_cast<int32_t*>(range_ctx + 0x1cu) = 0; // parallel mode

    MockPdxPtrArr pdx_countries{ nullptr, country_ptrs.data(), 48, 48 };
    void* pass5_ctx = &pdx_countries;
    test_invoke_pass5_dispatch(range_ctx, &pass5_ctx, nullptr, nullptr);

    const S8DStormVisStats st5 = get_s8d_storm_vis_stats();
    check(st5.pass5_batches == 1u &&
          st5.pass5_countries_unchanged == 36u &&
          st5.pass5_countries_updated == 12u &&
          g_pass5_vanilla_calls.load() == 12u,
          "S8D2a Pass 5 fast-skipped all 36 unchanged countries and updated all 12 changed countries");

    // Verify all 12 changed countries now have {bp0, bp5} and a 2nd run with verify_mode=true skips all 48!
    env.verify_mode = true;
    configure_s8d_test_env(&env, 4u);
    reset_s8d_storm_vis_stats_for_test();
    test_invoke_pass5_dispatch(range_ctx, &pass5_ctx, nullptr, nullptr);
    const S8DStormVisStats st5_v = get_s8d_storm_vis_stats();
    check(st5_v.pass5_countries_unchanged == 48u && st5_v.verify_checks == 48u && st5_v.verify_mismatches == 0u,
          "S8D2a Pass 5 shadow verifier: 48 checks, 0 mismatches");

    // Pass 6 parallel LPT dispatch check
    g_pass6_base = countries.data();
    for (auto& r : g_pass6_records) {
        r.calls.store(0u);
        r.seen_tls_idx.store(-1);
        r.seen_rng0.store(0u);
    }
    uint32_t rng_table[1000]{};
    rng_table[0] = 0xCAFEBABEu;
    struct Pass6Ctx {
        MockPdxPtrArr* arr;
        uint32_t*      rng;
    } pass6_ctx{ &pdx_countries, rng_table };

    test_invoke_pass6_dispatch(range_ctx, &pass6_ctx, nullptr, nullptr);
    bool pass6_all_exact = true;
    for (int32_t i = 0; i < 48; ++i) {
        if (g_pass6_records[i].calls.load() != 1u ||
            g_pass6_records[i].seen_tls_idx.load() != i ||
            g_pass6_records[i].seen_rng0.load() != 0xCAFEBABEu) {
            pass6_all_exact = false;
            break;
        }
    }
    check(pass6_all_exact, "S8D2b Pass 6 LPT work-stealing executed all 48 countries once with exact TLS orig_idx");
    g_pass5_gal  = nullptr;
    g_pass6_base = nullptr;
}

// ============================================================================
// Test 8: S8D2c GetUniqueSpecies, S8D2d SpeciesHasHappiness,
//         S8D2e CalcStarbaseUsage & Valid Standalone JSON
// ============================================================================
struct CountryInnerHarness {
    MockEntityPool                pl_pool;
    MockPlanet                    null_pl;
    MockEntityPool                pg_pool;
    MockPopGroup                  null_pg;
    MockEntityPool                sp_pool;
    MockSpecies                   null_sp;
    MockEntityPool                gal_pool;
    MockGalObj                    null_gal;
    MockEntityPool                c_pool;
    MockCountry                   null_c;
    MockEntityPool                st_pool;
    MockStation                   null_st;
    MockEntityPool                mg_pool;
    MockMega                      null_mg;

    std::vector<MockSpecies>      species;
    std::vector<MockPopGroup>     pop_groups;
    std::vector<MockPlanet>       planets;
    std::vector<MockGalObj>       systems;
    std::vector<MockStationClass> st_classes;
    std::vector<MockStation>      stations;
    std::vector<MockMegaType>     mg_types;
    std::vector<MockMega>         megas;
};

CountryInnerHarness* g_inner_h = nullptr;

int32_t __fastcall mock_orig_get_unique_species_0x007cbde0(
    const void* country_v, int32_t max_out, void** out_sp, int32_t* out_cnt)
{
    const auto* cb = static_cast<const uint8_t*>(country_v);
    const int32_t col_cnt   = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryColoniesCntOff);
    const uint32_t* col_arr = *reinterpret_cast<const uint32_t* const*>(cb + s8d_rva::kCountryColoniesDataOff);
    std::vector<void*> seen;
    for (int32_t ci = 0; ci < col_cnt; ++ci) {
        const uint32_t pidx = col_arr[ci] & 0x00FFFFFFu;
        const auto* pl = static_cast<const uint8_t*>(g_inner_h->pl_pool.slots[pidx].ptr);
        const int32_t pg_cnt   = *reinterpret_cast<const int32_t*>(pl + s8d_rva::kPlanetPopGroupsCntOff);
        const uint32_t* pg_arr = *reinterpret_cast<const uint32_t* const*>(pl + s8d_rva::kPlanetPopGroupsDataOff);
        for (int32_t pi = 0; pi < pg_cnt; ++pi) {
            const uint32_t pgidx = pg_arr[pi] & 0x00FFFFFFu;
            const auto* pg = static_cast<const uint8_t*>(g_inner_h->pg_pool.slots[pgidx].ptr);
            const uint32_t sph = *reinterpret_cast<const uint32_t*>(pg + s8d_rva::kPopGroupSpeciesHandleOff);
            const uint32_t sidx = sph & 0x00FFFFFFu;
            uint8_t* sp = g_inner_h->null_sp.raw;
            if (sidx < g_inner_h->sp_pool.slots.size() && g_inner_h->sp_pool.slots[sidx].ptr) {
                auto* cand = static_cast<uint8_t*>(g_inner_h->sp_pool.slots[sidx].ptr);
                if (*reinterpret_cast<const uint32_t*>(cand + s8d_rva::kEntityHandle10Off) == sph) sp = cand;
            }
            auto* vt = *reinterpret_cast<void* const* const*>(sp + s8d_rva::kEntitySubObj08Off);
            if (!vt || vt[1] != reinterpret_cast<void*>(&mock_is_valid_true)) continue;
            auto it = std::find(seen.begin(), seen.end(), static_cast<void*>(sp));
            int32_t slot = -1;
            if (it == seen.end()) {
                slot = static_cast<int32_t>(seen.size());
                seen.push_back(sp);
                if (slot < max_out) {
                    if (out_sp)  out_sp[slot]  = sp;
                    if (out_cnt) out_cnt[slot] = *reinterpret_cast<const int32_t*>(pg + s8d_rva::kPopGroupPopAmountOff);
                }
            } else {
                slot = static_cast<int32_t>(it - seen.begin());
                if (out_cnt && slot < max_out) {
                    out_cnt[slot] += *reinterpret_cast<const int32_t*>(pg + s8d_rva::kPopGroupPopAmountOff);
                }
            }
        }
    }
    return static_cast<int32_t>(seen.size());
}

std::atomic<uint32_t> g_mock_vec_dtor_calls{0};
void* __fastcall mock_event_scope_ctor(void* sc_v) {
    auto* sc = static_cast<uint8_t*>(sc_v);
    std::memset(sc, 0, 0x170u);
    *reinterpret_cast<int32_t*>(sc + 0x24u)  = -1;
    *reinterpret_cast<uint8_t**>(sc + 0x30u) = sc;
    *reinterpret_cast<uint8_t**>(sc + 0x38u) = sc;
    *reinterpret_cast<uint8_t**>(sc + 0x40u) = sc;
    *reinterpret_cast<uint32_t*>(sc + 0x68u) = 0xe5f10afau;
    *reinterpret_cast<uint8_t**>(sc + 0x78u) = sc + 0x88u;
    *reinterpret_cast<int32_t*>(sc + 0x80u)  = 4;
    *reinterpret_cast<int32_t*>(sc + 0x84u)  = 0;
    return sc;
}
void __fastcall mock_scope_vec_dtor(void*) {
    g_mock_vec_dtor_calls.fetch_add(1u, std::memory_order_relaxed);
}
void __fastcall mock_scope_extra_free(void*) {}

uint8_t __fastcall mock_rule_eval_vt2(void* /*rule_sub8*/, void* scope_v) {
    auto* s_sc = static_cast<uint8_t*>(scope_v);
    const auto* p_sc = *reinterpret_cast<const uint8_t* const*>(s_sc + 0x30u);
    const auto* c_sc = *reinterpret_cast<const uint8_t* const*>(s_sc + 0x38u);
    if (!p_sc || !c_sc) return 0u;
    if (*reinterpret_cast<const uint64_t*>(p_sc + 0x08u) != 0x20ULL ||
        *reinterpret_cast<const uint64_t*>(c_sc + 0x08u) != 0x04ULL ||
        *reinterpret_cast<const uint64_t*>(s_sc + 0x08u) != 0x800ULL) {
        return 0u;
    }
    const uint32_t sp_h   = *reinterpret_cast<const uint32_t*>(s_sc + 0x10u);
    const uint32_t sp_idx = sp_h & 0x00FFFFFFu;
    // Simulate a modded trigger occasionally dirtying saved_targets.size (+0x84) to test scrub_scope_if_dirty!
    if ((sp_idx & 1u) != 0u) {
        *reinterpret_cast<int32_t*>(s_sc + 0x84u) = 2;
    }
    const auto* sp = reinterpret_cast<const MockSpecies*>(g_inner_h->sp_pool.slots[sp_idx].ptr);
    const uint32_t c_h = *reinterpret_cast<const uint32_t*>(c_sc + 0x10u);
    return (sp && sp->happy_flag != 0u && (c_h & 1u) == 0u) ? 1u : 0u;
}

void* g_mock_rule_vt[4] = { nullptr, nullptr, reinterpret_cast<void*>(&mock_rule_eval_vt2), nullptr };
struct MockRuleEntry {
    uint64_t header = 0;
    void**   vt_sub8 = g_mock_rule_vt;
} g_mock_rule_24{};

void* __fastcall mock_get_game_rule_entry(void* /*tbl*/, int32_t rule_id) {
    return (rule_id == s8d_rva::kRuleIdSpeciesHasHappiness) ? &g_mock_rule_24 : nullptr;
}

uint8_t __fastcall mock_orig_species_happiness_0x0062db70(
    void* /*rule_mgr*/, void* species_v, uint32_t country_h, uint32_t /*planet_h*/, uintptr_t a5)
{
    // Mirror 0x0062dba7 (`mov dword ptr [rbp + 0x430], 0`) writing to 5th stack slot `[entry_rsp + 0x28]`
    *reinterpret_cast<volatile uint32_t*>(&a5) = 0u;
    const auto* sp_b = static_cast<const uint8_t*>(species_v);
    auto* vt = *reinterpret_cast<void* const* const*>(sp_b + s8d_rva::kEntitySubObj08Off);
    if (!vt || vt[1] != reinterpret_cast<void*>(&mock_is_valid_true)) return 0u;
    const auto* sp = reinterpret_cast<const MockSpecies*>(species_v);
    return (sp->happy_flag != 0u && (country_h & 1u) == 0u) ? 1u : 0u;
}

void* __fastcall mock_mega_get_owner(void* mega_v) {
    return reinterpret_cast<MockMega*>(mega_v)->owner;
}

int64_t* __fastcall mock_orig_calc_starbase_usage_0x0081f770(const void* country_v, int64_t* out_val) {
    const auto* cb = static_cast<const uint8_t*>(country_v);
    const uint32_t* sys_arr = *reinterpret_cast<const uint32_t* const*>(cb + s8d_rva::kCountryBorderAllSysDataOff);
    const int32_t   sys_cnt = *reinterpret_cast<const int32_t*>(cb + s8d_rva::kCountryBorderAllSysCntOff);
    int64_t sum = 0LL;
    for (int32_t i = 0; i < sys_cnt; ++i) {
        const auto* sys = static_cast<const uint8_t*>(g_inner_h->gal_pool.slots[sys_arr[i] & 0x00FFFFFFu].ptr);
        const int32_t mg_cnt   = *reinterpret_cast<const int32_t*>(sys + s8d_rva::kGalObjMegasCntOff);
        const uint32_t* mg_arr = *reinterpret_cast<const uint32_t* const*>(sys + s8d_rva::kGalObjMegasDataOff);
        for (int32_t mi = 0; mi < mg_cnt; ++mi) {
            auto* mega = reinterpret_cast<MockMega*>(g_inner_h->mg_pool.slots[mg_arr[mi] & 0x00FFFFFFu].ptr);
            if (mega->owner == country_v) {
                const auto* mtp = *reinterpret_cast<const uint8_t* const*>(mega->raw + s8d_rva::kMegaTypePtrOff);
                sum += *reinterpret_cast<const int64_t*>(mtp + s8d_rva::kMegaTypeUsageOff);
            }
        }
        const int32_t st_cnt   = *reinterpret_cast<const int32_t*>(sys + s8d_rva::kGalObjStationsCntOff);
        const uint32_t* st_arr = *reinterpret_cast<const uint32_t* const*>(sys + s8d_rva::kGalObjStationsDataOff);
        for (int32_t si = 0; si < st_cnt; ++si) {
            const auto* stn = static_cast<const uint8_t*>(g_inner_h->st_pool.slots[st_arr[si] & 0x00FFFFFFu].ptr);
            const uint32_t own_h = *reinterpret_cast<const uint32_t*>(stn + s8d_rva::kStationOwnerHandleOff);
            const uint32_t cidx  = own_h & 0x00FFFFFFu;
            const void* resolved_c = g_inner_h->null_c.raw;
            if (cidx < g_inner_h->c_pool.slots.size() && g_inner_h->c_pool.slots[cidx].ptr) {
                const auto* cand = static_cast<const uint8_t*>(g_inner_h->c_pool.slots[cidx].ptr);
                if (*reinterpret_cast<const uint32_t*>(cand + s8d_rva::kCountryHandleOff) == own_h) {
                    resolved_c = cand;
                }
            }
            if (resolved_c == country_v) {
                const auto* cls = *reinterpret_cast<const uint8_t* const*>(stn + s8d_rva::kStationClassPtrOff);
                sum += *reinterpret_cast<const int64_t*>(cls + s8d_rva::kStationClassUsageOff);
            }
        }
    }
    *out_val = sum;
    return out_val;
}

void test_country_pass6_inner_functions_and_json() {
    std::printf("--- Test 8: S8D2c/d/e Pass 6 Inner Algorithms, Fast TEB TLS & Standalone JSON ---\n");
    CountryInnerHarness h{};
    g_inner_h = &h;

    // Sparse species pool (slots up to 960, only 12 active species + 1 invalid species!)
    h.sp_pool.init(1000u, 980);
    h.null_sp.init(0xFFFFFFFFu, false, 0u);
    h.species.resize(13);
    std::vector<uint32_t> sp_handles(13);
    for (int i = 0; i < 13; ++i) {
        const uint32_t sparse_idx = static_cast<uint32_t>(i * 75 + 10); // reaches 910!
        const uint32_t sh = (0x04u << 24) | sparse_idx;
        h.species[i].init(sh, i != 12, static_cast<uint8_t>((i % 3) != 0));
        h.sp_pool.bind(sparse_idx, h.species[i].raw);
        sp_handles[i] = sh;
    }

    h.pg_pool.init(512u, 400);
    h.null_pg.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0);
    h.pl_pool.init(64u, 32);
    h.null_pl.init(0xFFFFFFFFu);

    h.planets.resize(8);
    h.pop_groups.resize(160);
    for (int pi = 0; pi < 8; ++pi) {
        const uint32_t pl_h = (0x05u << 24) | static_cast<uint32_t>(pi);
        h.planets[pi].init(pl_h);
        for (int k = 0; k < 20; ++k) {
            const int pg_i = pi * 20 + k;
            const uint32_t pg_h = (0x06u << 24) | static_cast<uint32_t>(pg_i);
            const uint32_t sp_h = sp_handles[(pg_i * 7 + pi) % 13];
            h.pop_groups[pg_i].init(pg_h, sp_h, 100 + pg_i * 5);
            h.pg_pool.bind(static_cast<uint32_t>(pg_i), h.pop_groups[pg_i].raw);
            h.planets[pi].pop_groups.push_back(pg_h);
        }
        h.planets[pi].sync();
        h.pl_pool.bind(static_cast<uint32_t>(pi), h.planets[pi].raw);
    }

    // Starbase & station usage setup across 20 systems
    h.gal_pool.init(64u, 32);
    h.null_gal.init(0xFFFFFFFFu, false, 0, 0);
    h.c_pool.init(16u, 8);
    h.null_c.init(0xFFFFFFFFu, false);
    h.st_pool.init(128u, 100);
    h.null_st.init(0xFFFFFFFFu, 0xFFFFFFFFu, nullptr);
    h.mg_pool.init(32u, 16);
    h.null_mg.init(0xFFFFFFFFu, nullptr, nullptr);

    MockCountry empire_a{}, empire_b{};
    const uint32_t h_emp_a = (1u << 24) | 2u; // even handle
    const uint32_t h_emp_b = (1u << 24) | 3u; // odd handle
    empire_a.init(h_emp_a, true);
    empire_b.init(h_emp_b, true);
    h.c_pool.bind(2u, empire_a.raw);
    h.c_pool.bind(3u, empire_b.raw);

    for (int pi = 0; pi < 8; ++pi) {
        empire_a.colonies.push_back((0x05u << 24) | static_cast<uint32_t>(pi));
    }

    h.st_classes.resize(2);
    h.st_classes[0].init(100000LL); // 1.0 starbase cap
    h.st_classes[1].init(0LL);      // 0.0 mining outpost
    h.mg_types.resize(1);
    h.mg_types[0].init(200000LL);   // 2.0 orbital ring / mega

    h.systems.resize(20);
    h.stations.resize(40);
    h.megas.resize(6);
    for (int s = 0; s < 20; ++s) {
        const uint32_t sysh = (1u << 24) | static_cast<uint32_t>(s);
        h.systems[s].init(sysh, true, 0, 0);
        // 2 stations per system (1 owned by A, 1 owned by B)
        for (int k = 0; k < 2; ++k) {
            const int si = s * 2 + k;
            const uint32_t sth = (7u << 24) | static_cast<uint32_t>(si);
            h.stations[si].init(sth, (k == 0) ? h_emp_a : h_emp_b, &h.st_classes[(s + k) % 2]);
            h.st_pool.bind(static_cast<uint32_t>(si), h.stations[si].raw);
            h.systems[s].stations.push_back(sth);
        }
        if (s < 6) {
            const uint32_t mgh = (8u << 24) | static_cast<uint32_t>(s);
            h.megas[s].init(mgh, (s % 2 == 0) ? empire_a.raw : empire_b.raw, &h.mg_types[0]);
            h.mg_pool.bind(static_cast<uint32_t>(s), &h.megas[s]);
            h.systems[s].megas.push_back(mgh);
        }
        h.systems[s].sync_arrays();
        h.gal_pool.bind(static_cast<uint32_t>(s), h.systems[s].raw);
        empire_a.border_all_sys.push_back(sysh);
    }
    empire_a.sync_arrays();
    empire_b.sync_arrays();

    S8DTestEnv env{};
    env.planet_pool_ptr          = h.pl_pool.raw;
    env.null_planet_ptr          = h.null_pl.raw;
    env.pop_group_pool_ptr       = h.pg_pool.raw;
    env.null_pop_group_ptr       = h.null_pg.raw;
    env.species_pool_ptr         = h.sp_pool.raw;
    env.null_species_ptr         = h.null_sp.raw;
    env.gal_obj_pool_ptr         = h.gal_pool.raw;
    env.null_gal_obj_ptr         = h.null_gal.raw;
    env.country_pool_ptr         = h.c_pool.raw;
    env.null_country_ptr         = h.null_c.raw;
    env.station_pool_ptr         = h.st_pool.raw;
    env.null_station_ptr         = h.null_st.raw;
    env.mega_pool_ptr            = h.mg_pool.raw;
    env.null_mega_ptr            = &h.null_mg;
    env.verify_mode              = true;
    env.orig_get_unique_species  = &mock_orig_get_unique_species_0x007cbde0;
    env.orig_species_happiness   = &mock_orig_species_happiness_0x0062db70;
    env.orig_calc_starbase_usage = &mock_orig_calc_starbase_usage_0x0081f770;
    env.fn_event_scope_ctor      = &mock_event_scope_ctor;
    env.fn_scope_vec_dtor        = &mock_scope_vec_dtor;
    env.fn_scope_extra_free      = &mock_scope_extra_free;
    env.fn_get_game_rule_entry   = &mock_get_game_rule_entry;
    env.fn_mega_get_owner        = &mock_mega_get_owner;
    configure_s8d_test_env(&env, 2u);
    reset_s8d_storm_vis_stats_for_test();
    g_mock_vec_dtor_calls.store(0u);

    // S8D2c tests: full buffer, out_counts != nullptr, max_out truncation, and 0-colony empty country
    void*   sp_out[32]{};
    int32_t cnt_out[32]{};
    const int32_t u1 = test_invoke_country_get_unique_species(empire_a.raw, 32, sp_out, nullptr);
    const int32_t u2 = test_invoke_country_get_unique_species(empire_a.raw, 32, sp_out, cnt_out);
    const int32_t u3 = test_invoke_country_get_unique_species(empire_a.raw, 5,  sp_out, cnt_out);
    const int32_t u4 = test_invoke_country_get_unique_species(empire_b.raw, 32, sp_out, nullptr);
    check(u1 == 12 && u2 == 12 && u3 == 12 && u4 == 0,
          "S8D2c GetUniqueSpecies returned exact unique counts across sparse species pool");

    // S8D2d tests: valid + invalid species across both countries
    std::vector<uint8_t> rule_mgr_buf(0xd400, 0u);
    for (int i = 0; i < 13; ++i) {
        const uint8_t r_a = test_invoke_rules_species_has_happiness(
            rule_mgr_buf.data(), h.species[i].raw, h_emp_a, 0xFFFFFFFFu, 0xDEADBEEFULL);
        const uint8_t e_a = mock_orig_species_happiness_0x0062db70(
            rule_mgr_buf.data(), h.species[i].raw, h_emp_a, 0xFFFFFFFFu, 0xDEADBEEFULL);
        const uint8_t r_b = test_invoke_rules_species_has_happiness(
            rule_mgr_buf.data(), h.species[i].raw, h_emp_b, 0xFFFFFFFFu, 0xDEADBEEFULL);
        const uint8_t e_b = mock_orig_species_happiness_0x0062db70(
            rule_mgr_buf.data(), h.species[i].raw, h_emp_b, 0xFFFFFFFFu, 0xDEADBEEFULL);
        if (r_a != e_a || r_b != e_b) {
            check(false, "S8D2d SpeciesHasHappiness mismatch");
        }
    }
    check(g_mock_vec_dtor_calls.load() > 0u,
          "S8D2d scrub_scope_if_dirty cleaned dirty saved_targets vector on reusable TLS scope");

    // S8D2e tests: starbase & megastructure usage
    int64_t usage_a = -1LL;
    int64_t usage_b = -1LL;
    int64_t* ret_a = test_invoke_country_calc_starbase_usage(empire_a.raw, &usage_a);
    int64_t* ret_b = test_invoke_country_calc_starbase_usage(empire_b.raw, &usage_b);
    // empire_a owns 10 stations of class 0 (10 * 100000 = 1,000,000) + 3 megas (3 * 200000 = 600,000) = 1,600,000
    check(ret_a == &usage_a && usage_a == 1600000LL && ret_b == &usage_b && usage_b == 0LL,
          "S8D2e CalcStarbaseUsage returned exact sret pointer and fixed-point usage sum");

    const S8DStormVisStats st = get_s8d_storm_vis_stats();
    check(st.fast_teb_tls, "Fast TEB TLS slot (__readgsqword(0x1480 + idx*8)) active");
    check(st.verify_mismatches == 0u && st.verify_checks == 32u,
          "S8D2c/d/e shadow verifier: 32 checks, 0 mismatches");

    // Standalone JSON formatting test (must be a standalone {...} JSON object with balanced braces/quotes)
    char json_buf[4096]{};
    size_t pos = 0;
    append_s8d_storm_vis_json(json_buf, sizeof(json_buf), &pos);
    const std::string jstr(json_buf, pos);
    int braces = 0;
    int quotes = 0;
    for (char c : jstr) {
        if (c == '{') ++braces;
        else if (c == '}') --braces;
        else if (c == '"') ++quotes;
    }
    check(!jstr.empty() && jstr.front() == '{' && jstr.back() == '}' &&
          braces == 0 && (quotes % 2) == 0 &&
          jstr.find("\"enabled\": true") != std::string::npos &&
          jstr.find("\"verify_mismatches\": 0") != std::string::npos,
          "append_s8d_storm_vis_json emits valid standalone JSON object");

    configure_s8d_test_env(nullptr);
    g_inner_h = nullptr;
}

} // namespace

int main() {
    std::printf("================================================================\n");
    std::printf("  Stage 8D Unit & PE64 Verification Suite (opt_s8d_storm_vis)\n");
    std::printf("================================================================\n");

    test_live_pe64_signatures();
    test_fixed_point_math();
    test_storm_manager_fast_skips();
    test_spatial_collect_radius();
    test_border_distance_in_hops();
    test_pass5_and_pass6_dispatch_and_topology();
    test_country_pass6_inner_functions_and_json();

    const int passed = g_pass.load();
    const int failed = g_fail.load();
    std::printf("================================================================\n");
    std::printf("  Result: %d passed, %d failed\n", passed, failed);
    std::printf("================================================================\n");
    return (failed == 0) ? 0 : 1;
}
