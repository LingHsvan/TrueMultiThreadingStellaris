#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "hook.h"
#include "opt_s8c_pop_daily.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>
#include <windows.h>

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
// 1. Verify Table, Forbidden-RVA Disjointness & Live PE64 Prologue Audit
// ============================================================================
constexpr uint32_t kForbiddenRvas[] = {
    // opt_s7m_species_ethic.cpp
    0x007cb990u, 0x00ed7760u, 0x00492290u, 0x004966c0u,
    // opt_s7m_colony.cpp
    0x00f6f850u, 0x00eeb840u, 0x00ee38e0u, 0x00ee8070u,
    0x00ee8ac0u, 0x00ee8f40u, 0x007492a0u,
    // opt_s7_popmod.cpp / opt_s5_daily.cpp / opt_daily.cpp
    0x002d87c0u, 0x002d8ff0u, 0x006ebed0u, 0x002d4bc0u,
    0x0033d380u, 0x002d4040u, 0x002ca070u, 0x002c9bf0u,
    // Sibling Stage 8A (s8a)
    0x00740700u, 0x002d6940u, 0x0074de30u, 0x006ee240u,
    // Sibling Stage 8B (s8b)
    0x00d82a30u, 0x00d80ba0u, 0x00d813e0u, 0x00d81680u,
    0x00e10e30u, 0x00da6560u, 0x00d7f150u,
    // Sibling Stage 8D (s8d)
    0x00f42cb0u, 0x00f45990u, 0x00f49700u, 0x00ec8790u,
    0x0034a230u, 0x00363190u, 0x007c1910u,
};

constexpr uint32_t kAllowedRvas[] = {
    0x0073cb50u,
    0x0073c720u,
};

HANDLE open_local_v462_exe(wchar_t* out_path, size_t out_cap) {
    wchar_t env_buf[MAX_PATH] = {};
    const wchar_t* candidates[4] = {};
    size_t n_cand = 0;

    if (GetEnvironmentVariableW(L"STELLARIS_V462_EXE", env_buf, MAX_PATH) > 0) {
        candidates[n_cand++] = env_buf;
    }
    candidates[n_cand++] = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    candidates[n_cand++] = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";

    for (size_t i = 0; i < n_cand; ++i) {
        HANDLE hf = CreateFileW(
            candidates[i], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf == INVALID_HANDLE_VALUE) continue;

        uint8_t hdr[4096] = {};
        DWORD rd = 0;
        bool is_v462 = false;
        if (ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024) {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
            if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
                static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= rd)
            {
                const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE &&
                    nt->FileHeader.TimeDateStamp == 0x6B12A621u)
                {
                    is_v462 = true;
                }
            }
        }
        if (is_v462) {
            if (out_path && out_cap > 0) {
                wcsncpy_s(out_path, out_cap, candidates[i], _TRUNCATE);
            }
            return hf;
        }
        CloseHandle(hf);
    }
    return INVALID_HANDLE_VALUE;
}

bool rva_to_file_offset(const IMAGE_SECTION_HEADER* secs, WORD nsec, uint32_t rva, uint32_t len, uint32_t* out_foff) {
    for (WORD s = 0; s < nsec; ++s) {
        const uint32_t va = secs[s].VirtualAddress;
        const uint32_t sz = secs[s].SizeOfRawData;
        if (rva >= va && rva + len <= va + sz) {
            *out_foff = secs[s].PointerToRawData + (rva - va);
            return true;
        }
    }
    return false;
}

bool read_pe_bytes_at_rva(HANDLE hf, const IMAGE_SECTION_HEADER* secs, WORD nsec, uint32_t rva, void* out_buf, uint32_t len) {
    uint32_t foff = 0;
    if (!rva_to_file_offset(secs, nsec, rva, len, &foff)) return false;
    LARGE_INTEGER pos{};
    pos.QuadPart = foff;
    DWORD rd = 0;
    return SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
           ReadFile(hf, out_buf, len, &rd, nullptr) &&
           rd == len;
}

void test_verify_table_and_live_pe64() {
    const mts::s8::S8cPopDailyVerifyEntry* entries = nullptr;
    const size_t n = mts::s8::get_s8c_pop_daily_verify_table(&entries);
    check(n == 2u && entries != nullptr, "S8C verify_table has 2 clean detour entries");

    for (size_t i = 0; i < n; ++i) {
        check(entries[i].name != nullptr && entries[i].expected_bytes != nullptr &&
              entries[i].len == 12u && !entries[i].is_code_patch,
              "verify_table entry well-formed");

        bool in_allowed = false;
        for (uint32_t a : kAllowedRvas) {
            if (entries[i].rva == a) {
                in_allowed = true;
                break;
            }
        }
        check(in_allowed, "hooked RVA strictly inside S8C exclusive allowlist");

        for (uint32_t f : kForbiddenRvas) {
            const bool overlaps = (entries[i].rva < f + 14u) && (f < entries[i].rva + 14u);
            check(!overlaps, "zero RVA or 14B window overlap with forbidden/sibling RVAs");
        }

        for (size_t j = i + 1; j < n; ++j) {
            const bool self_overlap = (entries[i].rva < entries[j].rva + 14u) &&
                                      (entries[j].rva < entries[i].rva + 14u);
            check(!self_overlap, "verify_table unique non-overlapping RVAs");
        }
    }

    wchar_t exe_path[MAX_PATH] = {};
    HANDLE hf = open_local_v462_exe(exe_path, MAX_PATH);
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("[SKIP] Local Stellaris v4.6.2 stellaris.exe not present; skipping live PE64 signature check.\n");
        return;
    }

    uint8_t hdr[4096] = {};
    DWORD rd = 0;
    LARGE_INTEGER zero_pos{};
    const bool hdr_ok = SetFilePointerEx(hf, zero_pos, nullptr, FILE_BEGIN) &&
                        ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024;
    check(hdr_ok, "read PE64 headers from local v4.6.2 stellaris.exe");

    if (hdr_ok) {
        const auto* dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
        const auto* nt   = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
        const auto* secs = IMAGE_FIRST_SECTION(nt);
        const WORD  nsec = nt->FileHeader.NumberOfSections;

        // Load .pdata directory to verify every hooked RVA is a top-level .pdata BeginAddress
        const auto& pdata_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        std::vector<uint8_t> pdata_raw(pdata_dd.Size);
        const bool pdata_ok = pdata_dd.Size >= 12u &&
                              read_pe_bytes_at_rva(hf, secs, nsec, pdata_dd.VirtualAddress, pdata_raw.data(), pdata_dd.Size);
        check(pdata_ok, "loaded .pdata exception directory from v4.6.2 stellaris.exe");

        for (size_t i = 0; i < n; ++i) {
            uint8_t code[32] = {};
            const bool code_ok = read_pe_bytes_at_rva(hf, secs, nsec, entries[i].rva, code, sizeof(code));
            check(code_ok, "read hooked RVA prologue bytes from PE64");
            if (code_ok) {
                check(std::memcmp(code, entries[i].expected_bytes, entries[i].len) == 0,
                      "live PE64 12-byte prologue matches expected signature");

                size_t stolen = 0;
                bool   short_br = false;
                bool   has_ret  = false;
                while (stolen < 5u) {
                    const mts::DecodedInsn di = mts::decode_x64_insn(code + stolen, sizeof(code) - stolen);
                    if (!di.valid || di.len == 0) break;
                    short_br = short_br || di.is_short_br;
                    has_ret  = has_ret  || di.is_ret;
                    stolen  += di.len;
                }
                check(stolen == 5u && !short_br && !has_ret,
                      "live PE64 prologue has clean 5-byte branch/ret-free stolen boundary");
            }

            if (pdata_ok) {
                bool found_begin = false;
                for (size_t off = 0; off + 12u <= pdata_raw.size(); off += 12u) {
                    uint32_t begin_rva = 0;
                    std::memcpy(&begin_rva, pdata_raw.data() + off, sizeof(uint32_t));
                    if (begin_rva == entries[i].rva) {
                        found_begin = true;
                        break;
                    }
                }
                check(found_begin, "hooked RVA is an exact .pdata RUNTIME_FUNCTION BeginAddress");
            }
        }

        // Verify exact machine bytes of our guarded-devirtualization target methods
        using namespace mts::s8::pop_daily_rva;
        uint8_t b_true[3] = {}, b_false[3] = {}, b_vt250[5] = {}, b_jobtype[8] = {}, b_keys[5] = {};
        check(read_pe_bytes_at_rva(hf, secs, nsec, kVtRetTrue, b_true, 3) &&
              b_true[0] == 0xB0 && b_true[1] == 0x01 && b_true[2] == 0xC3,
              "live PE64 kVtRetTrue (0x001c9600) == `mov al, 1; ret`");
        check(read_pe_bytes_at_rva(hf, secs, nsec, kVtRetFalse, b_false, 3) &&
              b_false[0] == 0x32 && b_false[1] == 0xC0 && b_false[2] == 0xC3,
              "live PE64 kVtRetFalse (0x0016e4b0) == `xor al, al; ret`");
        check(read_pe_bytes_at_rva(hf, secs, nsec, kVtScratch250GetArr, b_vt250, 5) &&
              b_vt250[0] == 0x48 && b_vt250[1] == 0x8D && b_vt250[2] == 0x41 &&
              b_vt250[3] == 0xE8 && b_vt250[4] == 0xC3,
              "live PE64 kVtScratch250GetArr (0x001cad30) == `lea rax, [rcx - 0x18]; ret`");
        check(read_pe_bytes_at_rva(hf, secs, nsec, kVtJobTypeIsValid, b_jobtype, 8) &&
              b_jobtype[0] == 0x80 && b_jobtype[1] == 0x79 && b_jobtype[2] == 0x71 &&
              b_jobtype[3] == 0x00 && b_jobtype[4] == 0x0F && b_jobtype[5] == 0x94 &&
              b_jobtype[6] == 0xC0 && b_jobtype[7] == 0xC3,
              "live PE64 kVtJobTypeIsValid (0x001cbad0) == `cmp byte [rcx+0x71], 0; sete al; ret`");
        check(read_pe_bytes_at_rva(hf, secs, nsec, kVtPropTableGetKeys, b_keys, 5) &&
              b_keys[0] == 0x48 && b_keys[1] == 0x8D && b_keys[2] == 0x41 &&
              b_keys[3] == 0x28 && b_keys[4] == 0xC3,
              "live PE64 kVtPropTableGetKeys (0x002a0270) == `lea rax, [rcx + 0x28]; ret`");
    }

    CloseHandle(hf);
}

// ============================================================================
// 2. Hermetic Mock Clausewitz Engine & Exact Reference Oracles
// ============================================================================
namespace rva = mts::s8::pop_daily_rva;

struct MockPoolSlot {
    uint64_t meta = 0;
    void*    ptr  = nullptr;
};

struct MockEntityPool {
    uint8_t                 raw[0x40]{};
    std::vector<MockPoolSlot> slots;

    void init(uint32_t cap) {
        std::memset(raw, 0, sizeof(raw));
        slots.assign(cap, MockPoolSlot{});
        void* p_slots = slots.data();
        std::memcpy(raw + rva::kPoolSlotsOff, &p_slots, sizeof(void*));
        std::memcpy(raw + rva::kPoolCapOff, &cap, sizeof(uint32_t));
    }

    void bind(uint32_t handle, void* obj) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        slots[idx].ptr = obj;
    }
};

struct SJobKey16 {
    uint32_t    job_h    = 0xFFFFFFFFu;
    uint32_t    pad      = 0u;
    const void* job_type = nullptr;
};
static_assert(sizeof(SJobKey16) == 16, "SJobKey16 must be 16 bytes");

struct ColonySlaveEntry12 {
    uint32_t pad0      = 0;
    int32_t  slave_cnt = 0;
    uint32_t species_h = 0xFFFFFFFFu;
};
static_assert(sizeof(ColonySlaveEntry12) == 12, "ColonySlaveEntry12 must be 12 bytes");

// Mock virtual functions
std::atomic<uint64_t> g_calls_vt_ret_true{0};
std::atomic<uint64_t> g_calls_vt_ret_false{0};
std::atomic<uint64_t> g_calls_vt_jobtype{0};
std::atomic<uint64_t> g_calls_vt250_get_arr{0};
std::atomic<uint64_t> g_calls_custom_vt250{0};
std::atomic<uint64_t> g_calls_get_owner_country{0};
std::atomic<uint64_t> g_calls_clear_nonworking{0};
std::atomic<uint64_t> g_calls_sync_1f0{0};
std::atomic<uint64_t> g_calls_sync_2b0{0};
std::atomic<uint64_t> g_calls_copy_cat{0};
std::atomic<uint64_t> g_calls_copy_hash{0};
std::atomic<uint64_t> g_calls_mod_prop_dirty{0};
std::atomic<uint64_t> g_calls_mod_enq_dirty{0};
std::atomic<uint64_t> g_calls_mod_lookup{0};
std::atomic<uint64_t> g_calls_tick_timed{0};
std::atomic<uint64_t> g_calls_calc_slaver{0};

uint8_t __fastcall mock_vt_ret_true(const void*) {
    g_calls_vt_ret_true.fetch_add(1u, std::memory_order_relaxed);
    return 1u;
}

uint8_t __fastcall mock_vt_ret_false(const void*) {
    g_calls_vt_ret_false.fetch_add(1u, std::memory_order_relaxed);
    return 0u;
}

uint8_t __fastcall mock_vt_jobtype_is_valid(const void* obj) {
    g_calls_vt_jobtype.fetch_add(1u, std::memory_order_relaxed);
    const auto* b = static_cast<const uint8_t*>(obj);
    return (b[rva::kJobTypeInvalidFlagOff] == 0u) ? 1u : 0u;
}

const uint8_t* __fastcall mock_vt250_get_arr_std(const void* sub250) {
    g_calls_vt250_get_arr.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<const uint8_t*>(sub250) - 0x18;
}

const uint8_t* __fastcall mock_vt250_get_arr_custom(const void* sub250) {
    g_calls_custom_vt250.fetch_add(1u, std::memory_order_relaxed);
    return static_cast<const uint8_t*>(sub250) - 0x18;
}

const uint8_t* __fastcall mock_vt_proptable_get_keys(const void* tbl) {
    return static_cast<const uint8_t*>(tbl) + 0x28;
}

uint8_t __fastcall mock_dummy_key1f0_valid(const void*, uint32_t) { return 1u; }
uint8_t __fastcall mock_dummy_key2b0_valid(const void*, const SJobKey16*) { return 1u; }

uintptr_t g_vt_valid_subobj[4]    = { 0, reinterpret_cast<uintptr_t>(&mock_vt_ret_true), 0, 0 };
uintptr_t g_vt_invalid_subobj[4]  = { 0, reinterpret_cast<uintptr_t>(&mock_vt_ret_false), 0, 0 };
uintptr_t g_vt_jobtype_obj[4]     = { 0, reinterpret_cast<uintptr_t>(&mock_vt_jobtype_is_valid), 0, 0 };
uintptr_t g_vt_scratch250_std[10] = {};
uintptr_t g_vt_scratch250_cus[10] = {};
uintptr_t g_vt_table1f0_std[10]   = {};
uintptr_t g_vt_table2b0_std[10]   = {};
uintptr_t g_vt_planet_std[16]     = {};
uint32_t  g_fake_modnode_hdr[4]   = { 0, 0, 0x42u, 0 }; // +0x08 = type_id 0x42

struct MockPlanet {
    uintptr_t* vptr    = g_vt_planet_std;
    uint32_t   owner_h = 0xFFFFFFFFu;
};

uint32_t* __fastcall mock_planet_get_owner_sret(void* planet, uint32_t* out_owner) {
    auto* pl = static_cast<MockPlanet*>(planet);
    *out_owner = pl ? pl->owner_h : 0xFFFFFFFFu;
    return out_owner;
}

struct MockWorld {
    uint8_t        game_state[0x100]{};
    uint8_t        parallel_flag = 0u;
    uint32_t       global_rng    = 777u;
    int32_t        max_slave_rk  = 1;

    MockEntityPool colony_pool;
    MockEntityPool job_pool;
    MockEntityPool country_pool;

    uint8_t        null_colony[0x1278]{};
    uint8_t        null_job[0x250]{};
    uint8_t        null_country[0x3700]{};
    uint8_t        null_job_type[0xb88]{};

    std::vector<MockPlanet> planets;

    void init_base() {
        g_vt_scratch250_std[7] = reinterpret_cast<uintptr_t>(&mock_vt250_get_arr_std);
        g_vt_scratch250_cus[7] = reinterpret_cast<uintptr_t>(&mock_vt250_get_arr_custom);

        g_vt_table1f0_std[3] = reinterpret_cast<uintptr_t>(&mock_dummy_key1f0_valid);
        g_vt_table1f0_std[7] = reinterpret_cast<uintptr_t>(&mock_vt_proptable_get_keys);
        g_vt_table1f0_std[8] = reinterpret_cast<uintptr_t>(&mock_vt_proptable_get_keys);

        g_vt_table2b0_std[3] = reinterpret_cast<uintptr_t>(&mock_dummy_key2b0_valid);
        g_vt_table2b0_std[7] = reinterpret_cast<uintptr_t>(&mock_vt_proptable_get_keys);
        g_vt_table2b0_std[8] = reinterpret_cast<uintptr_t>(&mock_vt_proptable_get_keys);

        g_vt_planet_std[0x58u / 8u] = reinterpret_cast<uintptr_t>(&mock_planet_get_owner_sret);

        std::memset(game_state, 0, sizeof(game_state));
        *reinterpret_cast<uint32_t*>(game_state + rva::kGameStateDateTicksOff) = 24000u;
        parallel_flag = 1u;
        global_rng    = 777u;
        max_slave_rk  = 1;

        // Sparse pools (capacity 64 so high sparse slot indices like 47, 59 work cleanly)
        colony_pool.init(64u);
        job_pool.init(64u);
        country_pool.init(64u);

        std::memset(null_colony, 0, sizeof(null_colony));
        *reinterpret_cast<uintptr_t**>(null_colony + rva::kColonyVtableSubObjOff) = g_vt_invalid_subobj;
        *reinterpret_cast<uint32_t*>(null_colony + rva::kColonyHandleOff)         = 0xFFFFFFFFu;

        std::memset(null_job, 0, sizeof(null_job));
        *reinterpret_cast<uintptr_t**>(null_job)                           = g_vt_invalid_subobj;
        *reinterpret_cast<uint32_t*>(null_job + rva::kPopJobHandleOff)     = 0xFFFFFFFFu;

        std::memset(null_country, 0, sizeof(null_country));
        *reinterpret_cast<uintptr_t**>(null_country + rva::kCountryVtableSubObjOff) = g_vt_invalid_subobj;
        *reinterpret_cast<uint32_t*>(null_country + rva::kCountryHandleOff)         = 0xFFFFFFFFu;

        std::memset(null_job_type, 0, sizeof(null_job_type));
        *reinterpret_cast<uintptr_t**>(null_job_type)                     = g_vt_invalid_subobj;
        null_job_type[rva::kJobTypeInvalidFlagOff]                        = 1u;
    }

    void reset_call_counters() {
        g_calls_vt_ret_true.store(0u, std::memory_order_relaxed);
        g_calls_vt_ret_false.store(0u, std::memory_order_relaxed);
        g_calls_vt_jobtype.store(0u, std::memory_order_relaxed);
        g_calls_vt250_get_arr.store(0u, std::memory_order_relaxed);
        g_calls_custom_vt250.store(0u, std::memory_order_relaxed);
        g_calls_get_owner_country.store(0u, std::memory_order_relaxed);
        g_calls_clear_nonworking.store(0u, std::memory_order_relaxed);
        g_calls_sync_1f0.store(0u, std::memory_order_relaxed);
        g_calls_sync_2b0.store(0u, std::memory_order_relaxed);
        g_calls_copy_cat.store(0u, std::memory_order_relaxed);
        g_calls_copy_hash.store(0u, std::memory_order_relaxed);
        g_calls_mod_prop_dirty.store(0u, std::memory_order_relaxed);
        g_calls_mod_enq_dirty.store(0u, std::memory_order_relaxed);
        g_calls_mod_lookup.store(0u, std::memory_order_relaxed);
        g_calls_tick_timed.store(0u, std::memory_order_relaxed);
        g_calls_calc_slaver.store(0u, std::memory_order_relaxed);
    }
};

MockWorld g_world{};
bool      g_inject_bad_serial_orig   = false;
bool      g_inject_bad_prepass2_orig = false;

template <size_t HandleOff>
uint8_t* ref_resolve(const uint8_t* pool, uint8_t* null_obj, uint32_t h) {
    if (pool) {
        const uint32_t idx = h & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + rva::kPoolSlotsOff);
            if (slots) {
                uint8_t* obj = *reinterpret_cast<uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj && *reinterpret_cast<const uint32_t*>(obj + HandleOff) == h) {
                    return obj;
                }
            }
        }
    }
    return null_obj;
}

bool ref_call_is_valid(const uint8_t* sub) {
    if (!sub) return false;
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(sub);
    if (!vt || !vt[1]) return false;
    using Fn = uint8_t (__fastcall*)(const void*);
    return reinterpret_cast<Fn>(vt[1])(sub) != 0u;
}

void* __fastcall mock_planet_get_coord(uint64_t coord_val) {
    if (coord_val == 0 || coord_val > g_world.planets.size()) return nullptr;
    return &g_world.planets[static_cast<size_t>(coord_val - 1u)];
}

uint8_t* ref_get_pg_owner_country(const uint8_t* pg) {
    g_calls_get_owner_country.fetch_add(1u, std::memory_order_relaxed);
    const uint32_t col_h = *reinterpret_cast<const uint32_t*>(pg + rva::kPgColonyHandleOff);
    const uint8_t* col   = ref_resolve<rva::kColonyHandleOff>(g_world.colony_pool.raw, g_world.null_colony, col_h);
    const uint64_t coord = *reinterpret_cast<const uint64_t*>(col + rva::kColonyCoordOff);
    void* planet = mock_planet_get_coord(coord);
    if (!planet) return g_world.null_country;
    uint32_t owner_h = 0xFFFFFFFFu;
    mock_planet_get_owner_sret(planet, &owner_h);
    return ref_resolve<rva::kCountryHandleOff>(g_world.country_pool.raw, g_world.null_country, owner_h);
}

void __fastcall mock_clear_nonworking_jobs(void* pop_group) {
    g_calls_clear_nonworking.fetch_add(1u, std::memory_order_relaxed);
    auto* pg = static_cast<uint8_t*>(pop_group);
    *reinterpret_cast<int32_t*>(pg + rva::kPgJob1f0AmtsSizeOff) = 0;
    *reinterpret_cast<int32_t*>(pg + rva::kPgJob1f0KeysSizeOff) = 0;
    *reinterpret_cast<int32_t*>(pg + rva::kPgJob2b0AmtsSizeOff) = 0;
    *reinterpret_cast<int32_t*>(pg + rva::kPgJob2b0KeysSizeOff) = 0;
    *reinterpret_cast<int32_t*>(pg + rva::kPgHash370CountOff)   = 0;
}

void __fastcall mock_sync_job_cat_2b0(void* pop_group, void* table_2b0) {
    g_calls_sync_2b0.fetch_add(1u, std::memory_order_relaxed);
    auto* pg  = static_cast<uint8_t*>(pop_group);
    auto* tbl = static_cast<uint8_t*>(table_2b0);

    int32_t*   amts    = *reinterpret_cast<int32_t* const*>(tbl + 0x10u);
    SJobKey16* keys    = *reinterpret_cast<SJobKey16* const*>(tbl + 0x30u);
    int32_t    amt_cnt = *reinterpret_cast<const int32_t*>(tbl + 0x1cu);
    int32_t    key_cnt = *reinterpret_cast<const int32_t*>(tbl + 0x3cu);

    bool dirty = false;
    for (int32_t i = 0; i < key_cnt; ++i) {
        if (amts[i] <= 0) {
            dirty = true;
            continue;
        }
        const uint32_t jh = keys[i].job_h;
        const auto*    jt = static_cast<const uint8_t*>(keys[i].job_type);
        uint8_t* job = ref_resolve<rva::kPopJobHandleOff>(g_world.job_pool.raw, g_world.null_job, jh);
        bool ok = ref_call_is_valid(job);
        if (!ok && jt) ok = ref_call_is_valid(jt);
        if (!ok && jt == g_world.null_job_type && jh == 0xFFFFFFFFu) ok = true;
        if (!ok) {
            amts[i] = 0;
            dirty   = true;
        }
    }

    if (dirty) {
        int32_t dst = 0;
        for (int32_t i = 0; i < key_cnt; ++i) {
            if (amts[i] > 0) {
                amts[dst] = amts[i];
                keys[dst] = keys[i];
                ++dst;
            }
        }
        key_cnt = dst;
        amt_cnt = dst;
        *reinterpret_cast<int32_t*>(tbl + 0x1cu) = amt_cnt;
        *reinterpret_cast<int32_t*>(tbl + 0x3cu) = key_cnt;
    }

    int32_t sum = 0;
    for (int32_t i = 0; i < amt_cnt; ++i) sum += amts[i];
    const int32_t pop_amt = *reinterpret_cast<const int32_t*>(pg + rva::kPgPopAmountOff);
    const int32_t diff    = pop_amt - sum;
    if (diff == 0) return;

    if (diff > 0) {
        // Add diff to unemployed key (-1, null_job_type)
        for (int32_t i = 0; i < key_cnt; ++i) {
            if (keys[i].job_h == 0xFFFFFFFFu && keys[i].job_type == g_world.null_job_type) {
                amts[i] += diff;
                return;
            }
        }
        keys[key_cnt] = SJobKey16{ 0xFFFFFFFFu, 0u, g_world.null_job_type };
        amts[amt_cnt] = diff;
        *reinterpret_cast<int32_t*>(tbl + 0x1cu) = amt_cnt + 1;
        *reinterpret_cast<int32_t*>(tbl + 0x3cu) = key_cnt + 1;
    } else if (pop_amt <= 0) {
        *reinterpret_cast<int32_t*>(tbl + 0x1cu) = 0;
        *reinterpret_cast<int32_t*>(tbl + 0x3cu) = 0;
    } else if (amt_cnt > 0) {
        amts[0] = pop_amt;
        for (int32_t i = 1; i < amt_cnt; ++i) amts[i] = 0;
    }
}

void __fastcall mock_sync_job_counts_1f0(void* pop_group) {
    g_calls_sync_1f0.fetch_add(1u, std::memory_order_relaxed);
    auto* pg  = static_cast<uint8_t*>(pop_group);
    auto* tbl = pg + rva::kPgJobTable1f0Off;

    int32_t*  amts    = *reinterpret_cast<int32_t* const*>(tbl + 0x10u);
    uint32_t* keys    = *reinterpret_cast<uint32_t* const*>(tbl + 0x30u);
    int32_t   amt_cnt = *reinterpret_cast<const int32_t*>(tbl + 0x1cu);
    int32_t   key_cnt = *reinterpret_cast<const int32_t*>(tbl + 0x3cu);

    bool dirty = false;
    for (int32_t i = 0; i < key_cnt; ++i) {
        if (amts[i] <= 0) {
            dirty = true;
            continue;
        }
        const uint32_t jh = keys[i];
        bool ok = (jh == 0xFFFFFFFFu);
        if (!ok) {
            uint8_t* job = ref_resolve<rva::kPopJobHandleOff>(g_world.job_pool.raw, g_world.null_job, jh);
            ok = ref_call_is_valid(job);
        }
        if (!ok) {
            amts[i] = 0;
            dirty   = true;
        }
    }

    if (dirty) {
        int32_t dst = 0;
        for (int32_t i = 0; i < key_cnt; ++i) {
            if (amts[i] > 0) {
                amts[dst] = amts[i];
                keys[dst] = keys[i];
                ++dst;
            }
        }
        key_cnt = dst;
        amt_cnt = dst;
        *reinterpret_cast<int32_t*>(tbl + 0x1cu) = amt_cnt;
        *reinterpret_cast<int32_t*>(tbl + 0x3cu) = key_cnt;
    }

    int32_t sum = 0;
    for (int32_t i = 0; i < amt_cnt; ++i) sum += amts[i];
    const int32_t pop_amt = *reinterpret_cast<const int32_t*>(pg + rva::kPgPopAmountOff);
    const int32_t diff    = pop_amt - sum;
    if (diff == 0) return;

    if (diff > 0) {
        for (int32_t i = 0; i < key_cnt; ++i) {
            if (keys[i] == 0xFFFFFFFFu) {
                amts[i] += diff;
                return;
            }
        }
        keys[key_cnt] = 0xFFFFFFFFu;
        amts[amt_cnt] = diff;
        *reinterpret_cast<int32_t*>(tbl + 0x1cu) = amt_cnt + 1;
        *reinterpret_cast<int32_t*>(tbl + 0x3cu) = key_cnt + 1;
    } else if (pop_amt <= 0) {
        *reinterpret_cast<int32_t*>(tbl + 0x1cu) = 0;
        *reinterpret_cast<int32_t*>(tbl + 0x3cu) = 0;
    } else if (amt_cnt > 0) {
        amts[0] = pop_amt;
        for (int32_t i = 1; i < amt_cnt; ++i) amts[i] = 0;
    }
}

void* __fastcall mock_copy_job_cat_table(void* dst_ptr, const void* src_ptr) {
    g_calls_copy_cat.fetch_add(1u, std::memory_order_relaxed);
    auto*       dst = static_cast<uint8_t*>(dst_ptr);
    const auto* src = static_cast<const uint8_t*>(src_ptr);
    const int32_t n_a = *reinterpret_cast<const int32_t*>(src + 0x1cu);
    const int32_t n_k = *reinterpret_cast<const int32_t*>(src + 0x3cu);
    int32_t*         da = *reinterpret_cast<int32_t* const*>(dst + 0x10u);
    const int32_t*   sa = *reinterpret_cast<const int32_t* const*>(src + 0x10u);
    SJobKey16*       dk = *reinterpret_cast<SJobKey16* const*>(dst + 0x30u);
    const SJobKey16* sk = *reinterpret_cast<const SJobKey16* const*>(src + 0x30u);
    if (n_a > 0 && da && sa) std::memcpy(da, sa, static_cast<size_t>(n_a) * sizeof(int32_t));
    if (n_k > 0 && dk && sk) std::memcpy(dk, sk, static_cast<size_t>(n_k) * sizeof(SJobKey16));
    *reinterpret_cast<int32_t*>(dst + 0x1cu) = n_a;
    *reinterpret_cast<int32_t*>(dst + 0x3cu) = n_k;
    return dst_ptr;
}

void* __fastcall mock_copy_hash_390(void* dst_ptr, const void* src_ptr) {
    g_calls_copy_hash.fetch_add(1u, std::memory_order_relaxed);
    auto*       dst = static_cast<uint8_t*>(dst_ptr);
    const auto* src = static_cast<const uint8_t*>(src_ptr);
    *reinterpret_cast<int32_t*>(dst + 0x10u)  = *reinterpret_cast<const int32_t*>(src + 0x10u);
    *reinterpret_cast<uint32_t*>(dst + 0x1cu) = *reinterpret_cast<const uint32_t*>(src + 0x1cu);
    return dst_ptr;
}

// Faithful reference implementation of 0x0073cb50
void __fastcall ref_orig_daily_serial(void* pop_group, void* scratch) {
    auto* pg = static_cast<uint8_t*>(pop_group);
    auto* sc = static_cast<uint8_t*>(scratch);

    if (g_inject_bad_serial_orig) {
        *reinterpret_cast<uint16_t*>(pg + rva::kPgFlagsOff) ^= 0x4000u;
        return;
    }

    const uint32_t col_h = *reinterpret_cast<const uint32_t*>(pg + rva::kPgColonyHandleOff);
    uint8_t* col = ref_resolve<rva::kColonyHandleOff>(g_world.colony_pool.raw, g_world.null_colony, col_h);
    if (!ref_call_is_valid(col + rva::kColonyVtableSubObjOff)) {
        return;
    }

    // bit 5 (0x20)
    if ((*reinterpret_cast<const uint16_t*>(sc + rva::kScratchDirtyMaskOff) & 0x0020u) != 0u) {
        *reinterpret_cast<uint64_t*>(pg + 0x3b0u) = *reinterpret_cast<const uint64_t*>(sc + 0x210u);
        *reinterpret_cast<uint64_t*>(sc + 0x210u) = 0ULL;
        *reinterpret_cast<int32_t*>(sc + 0x22cu)  = 0;
        *reinterpret_cast<uint16_t*>(sc + rva::kScratchDirtyMaskOff) &= 0xFFDFu;
    }

    // (scratch + 0x250)->vt[7]() + [scratch + 0x270] > 0
    const uint8_t* sub250 = sc + rva::kScratchShiftedSubObj250Off;
    const auto* vt250 = *reinterpret_cast<const uintptr_t* const*>(sub250);
    if (vt250 && vt250[7]) {
        using GetArrFn = const uint8_t* (__fastcall*)(const void*);
        const uint8_t* arr = reinterpret_cast<GetArrFn>(vt250[7])(sub250);
        if (arr && *reinterpret_cast<const int32_t*>(arr + 0x14u) > 0) {
            const int32_t ebp = *reinterpret_cast<const int32_t*>(sc + rva::kScratchShiftedPopCountOff);
            if (ebp > 0) {
                *reinterpret_cast<int32_t*>(sc + rva::kScratchShiftedPopCountOff) = 0;
                *reinterpret_cast<int32_t*>(sc + rva::kScratchShiftedArrSizeOff)  = 0;
                *reinterpret_cast<uint16_t*>(pg + rva::kPgFlagsOff) |= 0x0002u;
            }
        }
    }

    // bit 3 (0x08)
    if ((*reinterpret_cast<const uint16_t*>(sc + rva::kScratchDirtyMaskOff) & 0x0008u) != 0u) {
        *reinterpret_cast<int32_t*>(sc + rva::kScratchShiftedPopCountOff) = 0;
        *reinterpret_cast<uint16_t*>(sc + rva::kScratchDirtyMaskOff) &= 0xFFF7u;
        *reinterpret_cast<uint16_t*>(pg + rva::kPgFlagsOff) |= 0x0002u;
    }

    // bit 0 (0x01)
    if ((*reinterpret_cast<const uint16_t*>(sc + rva::kScratchDirtyMaskOff) & 0x0001u) != 0u) {
        *reinterpret_cast<int32_t*>(sc + rva::kScratchShiftedPopCountOff) = 0;
        *reinterpret_cast<uint16_t*>(sc + rva::kScratchDirtyMaskOff) &= 0xFFFEu;
        *reinterpret_cast<uint16_t*>(pg + rva::kPgFlagsOff) |= 0x0002u;
    }

    // Vanilla's unconditional dead call on 99.8%+ of pop groups!
    uint8_t* owner_country = ref_get_pg_owner_country(pg);

    if (sc[rva::kScratchCanWorkJobsOff] == 0u) {
        mock_clear_nonworking_jobs(pg);
        return;
    }

    // bit 7 (0x80)
    if ((*reinterpret_cast<const uint16_t*>(sc + rva::kScratchDirtyMaskOff) & 0x0080u) != 0u) {
        mock_copy_job_cat_table(pg + rva::kPgJobCatTable2b0Off, sc + rva::kScratchJobCat110Off);
        mock_copy_hash_390(pg + rva::kPgHash370Off, sc + rva::kScratchHash1d0Off);
        *reinterpret_cast<uint16_t*>(sc + rva::kScratchDirtyMaskOff) &= 0xFF7Fu;
    }

    mock_sync_job_cat_2b0(pg, pg + rva::kPgJobCatTable2b0Off);
    mock_sync_job_counts_1f0(pg);

    // bit 6 (0x40) - the ONLY place owner_country is ever read
    if ((*reinterpret_cast<const uint16_t*>(sc + rva::kScratchDirtyMaskOff) & 0x0040u) != 0u) {
        mock_sync_job_cat_2b0(pg, sc + rva::kScratchJobCat50Off);
        if (owner_country != g_world.null_country) {
            *reinterpret_cast<uint32_t*>(pg + 0x538u) =
                *reinterpret_cast<const uint32_t*>(owner_country + rva::kCountryHandleOff);
        }
        mock_sync_job_counts_1f0(pg);
        *reinterpret_cast<uint16_t*>(sc + rva::kScratchDirtyMaskOff) &= 0xFFBFu;
    }
}

void __fastcall mock_modnode_prop_dirty(void*, uint32_t) {
    g_calls_mod_prop_dirty.fetch_add(1u, std::memory_order_relaxed);
}

void __fastcall mock_modmgr_enqueue_dirty(void*, int32_t, uint32_t) {
    g_calls_mod_enq_dirty.fetch_add(1u, std::memory_order_relaxed);
}

int64_t* __fastcall mock_mod_value_lookup(const void* mod_ptr, int64_t* out_val, int32_t mod_id) {
    g_calls_mod_lookup.fetch_add(1u, std::memory_order_relaxed);
    const auto* mod  = static_cast<const uint8_t*>(mod_ptr);
    const int32_t* ids  = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);
    const int64_t* vals = *reinterpret_cast<const int64_t* const*>(mod + 0x38u);
    const int32_t  cnt  = *reinterpret_cast<const int32_t*>(mod + 0x1cu);
    int64_t found = 0;
    if (ids && vals && cnt > 0) {
        for (int32_t i = 0; i < cnt; ++i) {
            if (ids[i] == mod_id) {
                found = vals[i];
                break;
            }
        }
    }
    *out_val = found;
    return out_val;
}

uint8_t __fastcall mock_tick_timed_mods(void* timed_arr) {
    g_calls_tick_timed.fetch_add(1u, std::memory_order_relaxed);
    auto* arr = static_cast<uint8_t*>(timed_arr);
    const int32_t sz = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    if (sz <= 0) return 0u;
    // Simulate expiring 1 timed modifier entry when sz > 0
    *reinterpret_cast<int32_t*>(arr + 0x14u) = sz - 1;
    return 1u;
}

uint8_t __fastcall mock_calc_slaver_guilds(void* pop_group, int32_t cur_slave_cnt) {
    g_calls_calc_slaver.fetch_add(1u, std::memory_order_relaxed);
    const auto* pg = static_cast<const uint8_t*>(pop_group);
    uint8_t* country = ref_get_pg_owner_country(pg);
    if (!ref_call_is_valid(country + rva::kCountryVtableSubObjOff)) return 0u;

    const uint8_t* cat = *reinterpret_cast<const uint8_t* const*>(pg + rva::kPgCategoryPtrOff);
    if (cat && *reinterpret_cast<const int32_t*>(cat + rva::kPopCategoryRankOff) > g_world.max_slave_rk) {
        return 0u;
    }

    int64_t mult_fp = 0;
    mock_mod_value_lookup(country + rva::kCountryModifierOff, &mult_fp, rva::kModCountryPopEnslavedMultId);
    if (mult_fp <= 0) return 0u;
    if (mult_fp >= 100000LL) return 1u;

    // Exact hysteresis threshold mirror of 0x00748888..0x00748904 (total species pops stored at country+0x100 for test)
    const int32_t total_sp_pops = *reinterpret_cast<const int32_t*>(country + 0x100u);
    const int64_t prod          = static_cast<int64_t>(total_sp_pops) * mult_fp;
    const int32_t target_slaves = static_cast<int32_t>((prod >= 0 ? (prod + 50000LL) : (prod - 50000LL)) / 100000LL);
    const uint16_t flags        = *reinterpret_cast<const uint16_t*>(pg + rva::kPgFlagsOff);
    const int32_t  pop_amt      = *reinterpret_cast<const int32_t*>(pg + rva::kPgPopAmountOff);
    const bool     was_slave    = ((flags >> 2) & 1u) != 0u;

    if (!was_slave) {
        if (cur_slave_cnt < target_slaves && (target_slaves - cur_slave_cnt) >= pop_amt) {
            return 1u;
        }
        return 0u;
    }
    if (cur_slave_cnt > target_slaves && (cur_slave_cnt - target_slaves) >= pop_amt) {
        return 0u;
    }
    return 1u;
}

void __fastcall ref_orig_daily_prepass2(void* pop_group, void* scratch) {
    auto*       pg = static_cast<uint8_t*>(pop_group);
    const auto* sc = static_cast<const uint8_t*>(scratch);

    if (g_inject_bad_prepass2_orig) {
        *reinterpret_cast<uint16_t*>(pg + rva::kPgFlagsOff) ^= 0x0004u;
        return;
    }

    auto mark_dirty = [&]() {
        const int32_t nid = *reinterpret_cast<const int32_t*>(pg + rva::kPgModNodeIdOff);
        if (nid != -1) {
            pg[rva::kPgModNodeDirtyOff] = 1u;
            mock_modnode_prop_dirty(pg + rva::kPgModNodeOff, 0xFFFFFFFFu);
            const uint8_t* nv = *reinterpret_cast<const uint8_t* const*>(pg + rva::kPgModNodeOff);
            mock_modmgr_enqueue_dirty(nullptr, nid, nv ? *reinterpret_cast<const uint32_t*>(nv + 8u) : 0u);
        }
    };

    const size_t pg_offs[4] = { rva::kPgCachedStat0Off, rva::kPgCachedStat1Off, rva::kPgCachedStat2Off, rva::kPgCachedStat3Off };
    const size_t sc_offs[4] = { rva::kScratchStat0Off,  rva::kScratchStat1Off,  rva::kScratchStat2Off,  rva::kScratchStat3Off  };
    for (int i = 0; i < 4; ++i) {
        const int64_t sv = *reinterpret_cast<const int64_t*>(sc + sc_offs[i]);
        int64_t*      pv = reinterpret_cast<int64_t*>(pg + pg_offs[i]);
        if (*pv != sv) {
            *pv = sv;
            mark_dirty();
        }
    }

    mock_copy_hash_390(pg + rva::kPgHash390Off, sc + rva::kScratchHash1f0Off);
    *reinterpret_cast<int64_t*>(pg + rva::kPgCachedStat4Off) = *reinterpret_cast<const int64_t*>(sc + rva::kScratchStat4Off);
    *reinterpret_cast<int64_t*>(pg + rva::kPgCachedStat5Off) = *reinterpret_cast<const int64_t*>(sc + rva::kScratchStat5Off);

    if (mock_tick_timed_mods(pg + rva::kPgTimedMods420Off) != 0u) {
        mark_dirty();
    }

    const uint16_t w274 = *reinterpret_cast<const uint16_t*>(sc + rva::kScratchDirtyMaskOff);
    uint16_t flg = *reinterpret_cast<const uint16_t*>(pg + rva::kPgFlagsOff);
    flg = static_cast<uint16_t>((flg & ~0x0020u) | (((w274 >> 4) & 1u) ? 0x0020u : 0u));
    flg = static_cast<uint16_t>((flg & ~0x0800u) | (((w274 >> 8) & 1u) ? 0x0800u : 0u));
    *reinterpret_cast<uint16_t*>(pg + rva::kPgFlagsOff) = flg;

    if ((w274 & 0x0004u) != 0u) {
        mark_dirty();
    }

    const uint32_t col_h = *reinterpret_cast<const uint32_t*>(pg + rva::kPgColonyHandleOff);
    const uint8_t* col   = ref_resolve<rva::kColonyHandleOff>(g_world.colony_pool.raw, g_world.null_colony, col_h);
    const uint32_t sp_h  = *reinterpret_cast<const uint32_t*>(pg + rva::kPgSpeciesHandleOff);
    int32_t slave_cnt = 0;
    const int32_t scnt = *reinterpret_cast<const int32_t*>(col + rva::kColonySlaveSpeciesCountOff);
    const uint8_t* sdat = *reinterpret_cast<const uint8_t* const*>(col + rva::kColonySlaveSpeciesDataOff);
    if (scnt > 0 && sdat) {
        for (int32_t i = 0; i < scnt; ++i) {
            const uint8_t* e = sdat + static_cast<size_t>(i) * 12u;
            if (*reinterpret_cast<const uint32_t*>(e + 8u) == sp_h) {
                slave_cnt = *reinterpret_cast<const int32_t*>(e + 4u);
                break;
            }
        }
    }

    const uint8_t slv = mock_calc_slaver_guilds(pg, slave_cnt);
    flg = *reinterpret_cast<const uint16_t*>(pg + rva::kPgFlagsOff);
    flg = static_cast<uint16_t>((flg & ~0x0004u) | (slv ? 0x0004u : 0u));
    flg = static_cast<uint16_t>((flg & ~0x0002u) | (((w274 >> 1) & 1u) ? 0x0002u : 0u));
    *reinterpret_cast<uint16_t*>(pg + rva::kPgFlagsOff) = flg;
}

mts::s8::S8cPopDailyTestEnv make_test_env(uint64_t verify_limit = 0u) {
    mts::s8::S8cPopDailyTestEnv env{};
    env.game_state_ptr            = g_world.game_state;
    env.colony_pool_ptr           = g_world.colony_pool.raw;
    env.null_colony_ptr           = g_world.null_colony;
    env.pop_job_pool_ptr          = g_world.job_pool.raw;
    env.null_pop_job_ptr          = g_world.null_job;
    env.country_pool_ptr          = g_world.country_pool.raw;
    env.null_country_ptr          = g_world.null_country;
    env.null_job_type_ptr         = g_world.null_job_type;
    env.mod_node_mgr_ptr          = nullptr;
    env.parallel_guard_flag_ptr   = &g_world.parallel_flag;
    env.global_rng_cnt_ptr        = &g_world.global_rng;
    env.slave_eligible_max_rank   = g_world.max_slave_rk;
    env.enable_serial             = true;
    env.enable_prepass2           = true;
    env.verify_limit              = verify_limit;

    env.va_vt_ret_true            = reinterpret_cast<uintptr_t>(&mock_vt_ret_true);
    env.va_vt_ret_false           = reinterpret_cast<uintptr_t>(&mock_vt_ret_false);
    env.va_vt_scratch250_get_arr  = reinterpret_cast<uintptr_t>(&mock_vt250_get_arr_std);
    env.va_vt_jobtype_is_valid    = reinterpret_cast<uintptr_t>(&mock_vt_jobtype_is_valid);
    env.va_vt_proptable_get_keys  = reinterpret_cast<uintptr_t>(&mock_vt_proptable_get_keys);
    env.va_vt_table1f0_key_valid  = reinterpret_cast<uintptr_t>(&mock_dummy_key1f0_valid);
    env.va_vt_table2b0_key_valid  = reinterpret_cast<uintptr_t>(&mock_dummy_key2b0_valid);

    env.orig_daily_serial         = &ref_orig_daily_serial;
    env.orig_daily_prepass2       = &ref_orig_daily_prepass2;

    env.fn_clear_nonworking_jobs  = &mock_clear_nonworking_jobs;
    env.fn_sync_job_counts_1f0    = &mock_sync_job_counts_1f0;
    env.fn_sync_job_cat_2b0       = &mock_sync_job_cat_2b0;
    env.fn_copy_job_cat_table     = &mock_copy_job_cat_table;
    env.fn_copy_hash_390          = &mock_copy_hash_390;
    env.fn_modnode_prop_dirty     = &mock_modnode_prop_dirty;
    env.fn_modmgr_enqueue_dirty   = &mock_modmgr_enqueue_dirty;
    env.fn_mod_value_lookup       = &mock_mod_value_lookup;
    env.fn_tick_timed_mods        = &mock_tick_timed_mods;
    env.fn_calc_slaver_guilds     = &mock_calc_slaver_guilds;
    env.fn_planet_get_coord       = &mock_planet_get_coord;
    return env;
}

// Deep-copyable PopGroup + Scratch fixture for exact fast-vs-reference parity comparison
struct SyntheticPopPair {
    uint8_t   pg[rva::kPopGroupByteSize]{};
    uint8_t   sc[rva::kPopDailyScratchStride]{};
    int32_t   amts_1f0[8]{};
    uint32_t  keys_1f0[8]{};
    int32_t   amts_2b0[8]{};
    SJobKey16 keys_2b0[8]{};
    int32_t   sc110_amts[8]{};
    SJobKey16 sc110_keys[8]{};
    int32_t   sc50_amts[8]{};
    SJobKey16 sc50_keys[8]{};

    void init_defaults(uint32_t pg_h, uint32_t col_h, uint32_t sp_h, const uint8_t* cat_ptr) {
        std::memset(pg, 0, sizeof(pg));
        std::memset(sc, 0, sizeof(sc));
        std::memset(amts_1f0, 0, sizeof(amts_1f0));
        std::memset(keys_1f0, 0, sizeof(keys_1f0));
        std::memset(amts_2b0, 0, sizeof(amts_2b0));
        std::memset(keys_2b0, 0, sizeof(keys_2b0));
        std::memset(sc110_amts, 0, sizeof(sc110_amts));
        std::memset(sc110_keys, 0, sizeof(sc110_keys));
        std::memset(sc50_amts, 0, sizeof(sc50_amts));
        std::memset(sc50_keys, 0, sizeof(sc50_keys));

        *reinterpret_cast<uintptr_t**>(pg + rva::kPgVtableSubObjOff) = g_vt_valid_subobj;
        *reinterpret_cast<uint32_t*>(pg + rva::kPgHandleOff)         = pg_h;
        *reinterpret_cast<uint32_t**>(pg + rva::kPgModNodeOff)       = g_fake_modnode_hdr;
        *reinterpret_cast<int32_t*>(pg + rva::kPgModNodeIdOff)       = 17;
        *reinterpret_cast<uint32_t*>(pg + rva::kPgSpeciesHandleOff)  = sp_h;
        *reinterpret_cast<const uint8_t**>(pg + rva::kPgCategoryPtrOff) = cat_ptr;
        *reinterpret_cast<uint32_t*>(pg + rva::kPgColonyHandleOff)   = col_h;
        *reinterpret_cast<uint32_t*>(pg + rva::kPgHash390LoadFactorOff) = 0x3f666666u;
        *reinterpret_cast<int64_t*>(pg + rva::kPgCachedStat0Off)     = 50000LL;
        *reinterpret_cast<int64_t*>(pg + rva::kPgCachedStat1Off)     = 100000LL;
        *reinterpret_cast<int64_t*>(pg + rva::kPgCachedStat2Off)     = 25000LL;
        *reinterpret_cast<int64_t*>(pg + rva::kPgCachedStat3Off)     = 10000LL;
        *reinterpret_cast<int64_t*>(pg + rva::kPgCachedStat4Off)     = 5000LL;
        *reinterpret_cast<int64_t*>(pg + rva::kPgCachedStat5Off)     = 2000LL;

        *reinterpret_cast<uintptr_t**>(pg + rva::kPgJobTable1f0Off)    = g_vt_table1f0_std;
        *reinterpret_cast<uintptr_t**>(pg + rva::kPgJobCatTable2b0Off) = g_vt_table2b0_std;

        *reinterpret_cast<int64_t*>(sc + rva::kScratchStat0Off)              = 50000LL;
        *reinterpret_cast<int64_t*>(sc + rva::kScratchStat1Off)              = 100000LL;
        *reinterpret_cast<int64_t*>(sc + rva::kScratchStat2Off)              = 25000LL;
        *reinterpret_cast<int64_t*>(sc + rva::kScratchStat3Off)              = 10000LL;
        *reinterpret_cast<int64_t*>(sc + rva::kScratchStat4Off)              = 5000LL;
        *reinterpret_cast<int64_t*>(sc + rva::kScratchStat5Off)              = 2000LL;
        sc[rva::kScratchCanWorkJobsOff]                                      = 1u;
        *reinterpret_cast<uint32_t*>(sc + rva::kScratchHash1f0LoadFactorOff) = 0x3f666666u;
        *reinterpret_cast<uintptr_t**>(sc + rva::kScratchShiftedSubObj250Off)= g_vt_scratch250_std;

        rebind_internal_pointers();
    }

    void rebind_internal_pointers() {
        *reinterpret_cast<int32_t**>(pg + rva::kPgJob1f0AmtsDataOff)  = amts_1f0;
        *reinterpret_cast<uint32_t**>(pg + rva::kPgJob1f0KeysDataOff) = keys_1f0;
        *reinterpret_cast<int32_t**>(pg + rva::kPgJob2b0AmtsDataOff)  = amts_2b0;
        *reinterpret_cast<SJobKey16**>(pg + rva::kPgJob2b0KeysDataOff)= keys_2b0;

        *reinterpret_cast<int32_t**>(sc + rva::kScratchJobCat110Off + 0x10u)   = sc110_amts;
        *reinterpret_cast<SJobKey16**>(sc + rva::kScratchJobCat110Off + 0x30u) = sc110_keys;
        *reinterpret_cast<int32_t**>(sc + rva::kScratchJobCat50Off + 0x10u)    = sc50_amts;
        *reinterpret_cast<SJobKey16**>(sc + rva::kScratchJobCat50Off + 0x30u)  = sc50_keys;
    }

    void clone_from(const SyntheticPopPair& src) {
        std::memcpy(this, &src, sizeof(SyntheticPopPair));
        rebind_internal_pointers();
    }

    bool equals_exact(const SyntheticPopPair& other) const {
        // Mask out internal self-pointing buffer addresses before bytewise comparison
        uint8_t pg_a[sizeof(pg)], pg_b[sizeof(pg)];
        uint8_t sc_a[sizeof(sc)], sc_b[sizeof(sc)];
        std::memcpy(pg_a, pg, sizeof(pg));
        std::memcpy(pg_b, other.pg, sizeof(pg));
        std::memcpy(sc_a, sc, sizeof(sc));
        std::memcpy(sc_b, other.sc, sizeof(sc));

        std::memset(pg_a + rva::kPgJob1f0AmtsDataOff, 0, 8);
        std::memset(pg_b + rva::kPgJob1f0AmtsDataOff, 0, 8);
        std::memset(pg_a + rva::kPgJob1f0KeysDataOff, 0, 8);
        std::memset(pg_b + rva::kPgJob1f0KeysDataOff, 0, 8);
        std::memset(pg_a + rva::kPgJob2b0AmtsDataOff, 0, 8);
        std::memset(pg_b + rva::kPgJob2b0AmtsDataOff, 0, 8);
        std::memset(pg_a + rva::kPgJob2b0KeysDataOff, 0, 8);
        std::memset(pg_b + rva::kPgJob2b0KeysDataOff, 0, 8);

        std::memset(sc_a + rva::kScratchJobCat110Off + 0x10u, 0, 8);
        std::memset(sc_b + rva::kScratchJobCat110Off + 0x10u, 0, 8);
        std::memset(sc_a + rva::kScratchJobCat110Off + 0x30u, 0, 8);
        std::memset(sc_b + rva::kScratchJobCat110Off + 0x30u, 0, 8);
        std::memset(sc_a + rva::kScratchJobCat50Off + 0x10u, 0, 8);
        std::memset(sc_b + rva::kScratchJobCat50Off + 0x10u, 0, 8);
        std::memset(sc_a + rva::kScratchJobCat50Off + 0x30u, 0, 8);
        std::memset(sc_b + rva::kScratchJobCat50Off + 0x30u, 0, 8);

        if (std::memcmp(pg_a, pg_b, sizeof(pg)) != 0) return false;
        if (std::memcmp(sc_a, sc_b, sizeof(sc)) != 0) return false;

        const int32_t n1a = *reinterpret_cast<const int32_t*>(pg + rva::kPgJob1f0AmtsSizeOff);
        const int32_t n1k = *reinterpret_cast<const int32_t*>(pg + rva::kPgJob1f0KeysSizeOff);
        const int32_t n2a = *reinterpret_cast<const int32_t*>(pg + rva::kPgJob2b0AmtsSizeOff);
        const int32_t n2k = *reinterpret_cast<const int32_t*>(pg + rva::kPgJob2b0KeysSizeOff);
        if (n1a > 0 && std::memcmp(amts_1f0, other.amts_1f0, static_cast<size_t>(n1a) * sizeof(int32_t)) != 0) return false;
        if (n1k > 0 && std::memcmp(keys_1f0, other.keys_1f0, static_cast<size_t>(n1k) * sizeof(uint32_t)) != 0) return false;
        if (n2a > 0 && std::memcmp(amts_2b0, other.amts_2b0, static_cast<size_t>(n2a) * sizeof(int32_t)) != 0) return false;
        if (n2k > 0 && std::memcmp(keys_2b0, other.keys_2b0, static_cast<size_t>(n2k) * sizeof(SJobKey16)) != 0) return false;
        return true;
    }
};

// ============================================================================
// 3. S8C1 (`0x0073cb50`) Steady-State, Dirty-Bit & Edge-Case Parity Tests
// ============================================================================
void test_s8c1_daily_serial_paths() {
    g_world.init_base();

    // Set up sparse colony @ slot 47 (gen 3 -> handle 0x0300002F), planet #1, country @ slot 19
    g_world.planets.assign(2, MockPlanet{});
    const uint32_t kCountryH = 0x02000013u;
    const uint32_t kColonyH  = 0x0300002Fu;
    const uint32_t kJob1H    = 0x0100003Bu; // sparse slot 59
    const uint32_t kJobDeadH = 0x05000015u; // generation mismatch slot 21

    uint8_t country[0x3700]{};
    *reinterpret_cast<uintptr_t**>(country + rva::kCountryVtableSubObjOff) = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(country + rva::kCountryHandleOff)         = kCountryH;
    g_world.country_pool.bind(kCountryH, country);

    g_world.planets[0].owner_h = kCountryH;

    uint8_t colony[0x1278]{};
    *reinterpret_cast<uintptr_t**>(colony + rva::kColonyVtableSubObjOff) = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(colony + rva::kColonyHandleOff)         = kColonyH;
    *reinterpret_cast<uint64_t*>(colony + rva::kColonyCoordOff)          = 1ULL;
    g_world.colony_pool.bind(kColonyH, colony);

    uint8_t job1[0x250]{};
    *reinterpret_cast<uintptr_t**>(job1)                       = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(job1 + rva::kPopJobHandleOff) = kJob1H;
    g_world.job_pool.bind(kJob1H, job1);

    uint8_t job_recycled[0x250]{};
    *reinterpret_cast<uintptr_t**>(job_recycled)                       = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(job_recycled + rva::kPopJobHandleOff) = 0x06000015u; // newer gen
    g_world.job_pool.bind(kJobDeadH, job_recycled);

    uint8_t valid_job_type[0xb88]{};
    *reinterpret_cast<uintptr_t**>(valid_job_type)      = g_vt_jobtype_obj;
    valid_job_type[rva::kJobTypeInvalidFlagOff]         = 0u;

    uint8_t invalid_job_type[0xb88]{};
    *reinterpret_cast<uintptr_t**>(invalid_job_type)    = g_vt_jobtype_obj;
    invalid_job_type[rva::kJobTypeInvalidFlagOff]       = 1u;

    uint8_t worker_cat[0xa00]{};
    *reinterpret_cast<int32_t*>(worker_cat + rva::kPopCategoryRankOff) = 0;

    const auto env = make_test_env(0u);
    mts::s8::configure_s8c_pop_daily_test_env(&env);

    // --- Case 3A: Invalid colony early exit (null handle, OOB handle, stale gen) ---
    for (uint32_t bad_col_h : { 0xFFFFFFFFu, 0x010000FFu, 0x0900002Fu }) {
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000001u, bad_col_h, 0x01000002u, worker_cat);
        ref_p.clone_from(fast_p);

        g_world.reset_call_counters();
        mts::s8::test_invoke_pop_group_daily_serial(fast_p.pg, fast_p.sc);
        const uint64_t fast_vt_false = g_calls_vt_ret_false.load();

        ref_orig_daily_serial(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C1 invalid colony early-exit matches reference bit-for-bit");
        check(fast_vt_false == 0u, "S8C1 invalid colony devirtualizes CNullColony IsValid with 0 indirect calls");
    }
    check(mts::s8::get_s8c_pop_daily_stats().serial_invalid_colony_skips == 3u,
          "S8C1 recorded 3 invalid_colony_skips");

    // --- Case 3B: Quiet Steady-State Working PopGroup (`bit_mask == 0`, 350 pops across 2 jobs + unemployed) ---
    {
        mts::s8::reset_s8c_pop_daily_state_for_test();
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000005u, kColonyH, 0x01000002u, worker_cat);
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgPopAmountOff) = 350;

        // 2b0: 200 on kJob1H, 100 on (stale job_h backed by valid_job_type!), 50 on (-1, null_job_type)
        fast_p.amts_2b0[0] = 200; fast_p.keys_2b0[0] = SJobKey16{ kJob1H,      0u, valid_job_type };
        fast_p.amts_2b0[1] = 100; fast_p.keys_2b0[1] = SJobKey16{ kJobDeadH,   0u, valid_job_type };
        fast_p.amts_2b0[2] = 50;  fast_p.keys_2b0[2] = SJobKey16{ 0xFFFFFFFFu, 0u, g_world.null_job_type };
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob2b0AmtsSizeOff) = 3;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob2b0KeysSizeOff) = 3;

        // 1f0: 300 on kJob1H, 50 on -1 (unemployed)
        fast_p.amts_1f0[0] = 300; fast_p.keys_1f0[0] = kJob1H;
        fast_p.amts_1f0[1] = 50;  fast_p.keys_1f0[1] = 0xFFFFFFFFu;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0AmtsSizeOff) = 2;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0KeysSizeOff) = 2;

        // Non-serial PrePass2 bits (bits 1, 2, 4, 8 = 0x0116) set in [scratch+0x274] AND [scratch+0x24c]>0 with [scratch+0x270]==0
        *reinterpret_cast<uint16_t*>(fast_p.sc + rva::kScratchDirtyMaskOff)     = 0x0116u;
        *reinterpret_cast<int32_t*>(fast_p.sc + rva::kScratchShiftedArrSizeOff) = 3;
        *reinterpret_cast<int32_t*>(fast_p.sc + rva::kScratchShiftedPopCountOff)= 0;

        ref_p.clone_from(fast_p);
        g_world.reset_call_counters();
        const uint32_t rng0 = g_world.global_rng;

        mts::s8::test_invoke_pop_group_daily_serial(fast_p.pg, fast_p.sc);

        check(g_calls_get_owner_country.load() == 0u &&
              g_calls_vt250_get_arr.load() == 0u &&
              g_calls_vt_ret_true.load() == 0u &&
              g_calls_vt_jobtype.load() == 0u &&
              g_calls_sync_2b0.load() == 0u &&
              g_calls_sync_1f0.load() == 0u,
              "S8C1 steady-state fast path executes ZERO indirect virtual calls, ZERO GetOwnerCountry, ZERO sync sub-calls");
        check(g_world.global_rng == rng0, "S8C1 steady-state preserves GlobalRNG sequence");

        const auto st = mts::s8::get_s8c_pop_daily_stats();
        check(st.serial_steady_fast_skips == 1u &&
              st.serial_owner_country_elided == 1u &&
              st.serial_vt250_elided == 1u,
              "S8C1 telemetry records steady_fast_skip + owner_country_elided + vt250_elided");

        ref_orig_daily_serial(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C1 steady-state multi-job pop group matches reference bit-for-bit");
    }

    // --- Case 3C: Non-steady table resyncs (pop growth delta, invalidated job, zero-amount slot) ---
    {
        // (i) Pop growth delta (pop_amount 350 -> 380 -> adds +30 unemployed)
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000006u, kColonyH, 0x01000002u, worker_cat);
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgPopAmountOff) = 380;
        fast_p.amts_2b0[0] = 350; fast_p.keys_2b0[0] = SJobKey16{ kJob1H, 0u, valid_job_type };
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob2b0AmtsSizeOff) = 1;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob2b0KeysSizeOff) = 1;
        fast_p.amts_1f0[0] = 350; fast_p.keys_1f0[0] = kJob1H;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0AmtsSizeOff) = 1;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0KeysSizeOff) = 1;
        ref_p.clone_from(fast_p);

        g_world.reset_call_counters();
        mts::s8::test_invoke_pop_group_daily_serial(fast_p.pg, fast_p.sc);
        check(g_calls_get_owner_country.load() == 0u &&
              g_calls_sync_2b0.load() == 1u &&
              g_calls_sync_1f0.load() == 1u,
              "S8C1 pop-amount delta resyncs 2b0+1f0 while still eliding dead GetOwnerCountry");
        ref_orig_daily_serial(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C1 pop-amount delta matches reference bit-for-bit");

        // (ii) Destroyed job & invalidated job_type (kJobDeadH + invalid_job_type)
        fast_p.init_defaults(0x01000007u, kColonyH, 0x01000002u, worker_cat);
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgPopAmountOff) = 100;
        fast_p.amts_2b0[0] = 100; fast_p.keys_2b0[0] = SJobKey16{ kJobDeadH, 0u, invalid_job_type };
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob2b0AmtsSizeOff) = 1;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob2b0KeysSizeOff) = 1;
        fast_p.amts_1f0[0] = 100; fast_p.keys_1f0[0] = kJobDeadH;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0AmtsSizeOff) = 1;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0KeysSizeOff) = 1;
        ref_p.clone_from(fast_p);

        g_world.reset_call_counters();
        mts::s8::test_invoke_pop_group_daily_serial(fast_p.pg, fast_p.sc);
        check(g_calls_get_owner_country.load() == 0u &&
              g_calls_sync_2b0.load() == 1u &&
              g_calls_sync_1f0.load() == 1u,
              "S8C1 destroyed job key triggers exact table prune/reassign without GetOwnerCountry");
        ref_orig_daily_serial(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C1 destroyed job key matches reference bit-for-bit");
    }

    // --- Case 3D: Non-working PopGroup (`[scratch + 0x30] == 0`) empty vs non-empty ---
    {
        // Already empty
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000008u, kColonyH, 0x01000002u, worker_cat);
        fast_p.sc[rva::kScratchCanWorkJobsOff] = 0u;
        ref_p.clone_from(fast_p);

        g_world.reset_call_counters();
        mts::s8::test_invoke_pop_group_daily_serial(fast_p.pg, fast_p.sc);
        check(g_calls_clear_nonworking.load() == 0u && g_calls_get_owner_country.load() == 0u,
              "S8C1 already-clear non-working pop group skips 0x00747610 and GetOwnerCountry");
        ref_orig_daily_serial(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C1 already-clear non-working pop group matches reference");

        // Newly non-working with lingering job
        fast_p.init_defaults(0x01000009u, kColonyH, 0x01000002u, worker_cat);
        fast_p.sc[rva::kScratchCanWorkJobsOff] = 0u;
        fast_p.amts_1f0[0] = 100; fast_p.keys_1f0[0] = kJob1H;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0AmtsSizeOff) = 1;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0KeysSizeOff) = 1;
        ref_p.clone_from(fast_p);

        g_world.reset_call_counters();
        mts::s8::test_invoke_pop_group_daily_serial(fast_p.pg, fast_p.sc);
        check(g_calls_clear_nonworking.load() == 1u && g_calls_get_owner_country.load() == 0u,
              "S8C1 newly non-working pop group invokes 0x00747610 while eliding dead GetOwnerCountry");
        ref_orig_daily_serial(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C1 newly non-working pop group matches reference");
    }

    // --- Case 3E: Every Individual Dirty Bit (`bit 0, 3, 5, 6, 7`) & `[rsi + 0x270] > 0` + Custom vt250 ---
    for (uint16_t bit : { uint16_t(0x0001u), uint16_t(0x0008u), uint16_t(0x0020u), uint16_t(0x0040u), uint16_t(0x0080u) }) {
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000010u + bit, kColonyH, 0x01000002u, worker_cat);
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgPopAmountOff) = 150;
        fast_p.amts_1f0[0] = 150; fast_p.keys_1f0[0] = kJob1H;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0AmtsSizeOff) = 1;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob1f0KeysSizeOff) = 1;
        fast_p.amts_2b0[0] = 150; fast_p.keys_2b0[0] = SJobKey16{ kJob1H, 0u, valid_job_type };
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob2b0AmtsSizeOff) = 1;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgJob2b0KeysSizeOff) = 1;

        // Populate scratch tables for bit 5, bit 6, bit 7
        *reinterpret_cast<uint64_t*>(fast_p.sc + 0x210u) = 0x12345678ULL;
        *reinterpret_cast<int32_t*>(fast_p.sc + 0x22cu)  = 4;
        fast_p.sc110_amts[0] = 150; fast_p.sc110_keys[0] = SJobKey16{ kJob1H, 0u, valid_job_type };
        *reinterpret_cast<int32_t*>(fast_p.sc + rva::kScratchJobCat110Off + 0x1cu) = 1;
        *reinterpret_cast<int32_t*>(fast_p.sc + rva::kScratchJobCat110Off + 0x3cu) = 1;
        fast_p.sc50_amts[0]  = 150; fast_p.sc50_keys[0]  = SJobKey16{ kJob1H, 0u, valid_job_type };
        *reinterpret_cast<int32_t*>(fast_p.sc + rva::kScratchJobCat50Off + 0x1cu)  = 1;
        *reinterpret_cast<int32_t*>(fast_p.sc + rva::kScratchJobCat50Off + 0x3cu)  = 1;
        *reinterpret_cast<uint16_t*>(fast_p.sc + rva::kScratchDirtyMaskOff) = static_cast<uint16_t>(bit | 0x0002u);

        ref_p.clone_from(fast_p);
        g_world.reset_call_counters();
        mts::s8::test_invoke_pop_group_daily_serial(fast_p.pg, fast_p.sc);
        if (bit == 0x0080u) {
            check(g_calls_get_owner_country.load() == 0u && g_calls_copy_cat.load() == 1u && g_calls_copy_hash.load() == 1u,
                  "S8C1 staggered 30-day bit-7-only commit elides GetOwnerCountry and skips steady 2b0/1f0 resync");
        }
        ref_orig_daily_serial(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C1 dirty bit parity matches reference bit-for-bit");
    }

    // `[rsi + 0x270] > 0` with `[rsi + 0x24c] > 0` (active ethic shift) vs `[rsi + 0x24c] == 0` (empty shifted array)
    for (int32_t arr_sz : { 0, 2 }) {
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000030u + static_cast<uint32_t>(arr_sz), kColonyH, 0x01000002u, worker_cat);
        *reinterpret_cast<int32_t*>(fast_p.sc + rva::kScratchShiftedPopCountOff) = 25;
        *reinterpret_cast<int32_t*>(fast_p.sc + rva::kScratchShiftedArrSizeOff)  = arr_sz;
        ref_p.clone_from(fast_p);

        g_world.reset_call_counters();
        mts::s8::test_invoke_pop_group_daily_serial(fast_p.pg, fast_p.sc);
        if (arr_sz == 0) {
            check(g_calls_get_owner_country.load() == 0u,
                  "S8C1 [rsi+0x270]>0 with empty [rsi+0x24c]==0 stays on fast path without GetOwnerCountry");
        }
        ref_orig_daily_serial(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C1 shifted pop count combination matches reference bit-for-bit");
    }

    // Custom non-standard vt250[7] vtable fallback check
    {
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000040u, kColonyH, 0x01000002u, worker_cat);
        *reinterpret_cast<uintptr_t**>(fast_p.sc + rva::kScratchShiftedSubObj250Off) = g_vt_scratch250_cus;
        ref_p.clone_from(fast_p);

        g_world.reset_call_counters();
        mts::s8::test_invoke_pop_group_daily_serial(fast_p.pg, fast_p.sc);
        check(g_calls_custom_vt250.load() == 1u, "S8C1 guarded devirtualization calls custom vt250[7] when overridden");
        ref_orig_daily_serial(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C1 custom vt250[7] matches reference");
    }
}

// ============================================================================
// 4. S8C2 (`0x0073c720`) PrePass2, Slaver-Guilds Cache & Zero-RFO Parity Tests
// ============================================================================
void test_s8c2_daily_prepass2_paths() {
    g_world.init_base();
    g_world.planets.assign(4, MockPlanet{});

    const uint32_t kEgalCountryH   = 0x0100000Au;
    const uint32_t kSlaverCountryH = 0x0100001Bu;
    const uint32_t kSpeciesH       = 0x01000003u;

    // Country A: Egalitarian (0 modifiers -> country_pop_enslaved_mult == 0)
    uint8_t egal_country[0x3700]{};
    *reinterpret_cast<uintptr_t**>(egal_country + rva::kCountryVtableSubObjOff) = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(egal_country + rva::kCountryHandleOff)         = kEgalCountryH;
    g_world.country_pool.bind(kEgalCountryH, egal_country);

    // Country B: Slaver Guilds (`0xae` = 40000 -> 40% enslaved ratio, 1000 total pops -> target 400 slaves)
    uint8_t slaver_country[0x3700]{};
    int32_t slaver_mod_ids[2]  = { 0x15, rva::kModCountryPopEnslavedMultId };
    int64_t slaver_mod_vals[2] = { 10000LL, 40000LL };
    *reinterpret_cast<uintptr_t**>(slaver_country + rva::kCountryVtableSubObjOff) = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(slaver_country + rva::kCountryHandleOff)         = kSlaverCountryH;
    *reinterpret_cast<int32_t*>(slaver_country + 0x100u)                          = 1000;
    *reinterpret_cast<int32_t**>(slaver_country + rva::kCountryModIdsDataOff)     = slaver_mod_ids;
    *reinterpret_cast<int32_t*>(slaver_country + rva::kCountryModIdsCountOff)     = 2;
    *reinterpret_cast<int64_t**>(slaver_country + rva::kCountryModifierOff + 0x38u) = slaver_mod_vals;
    g_world.country_pool.bind(kSlaverCountryH, slaver_country);

    g_world.planets[0].owner_h = kEgalCountryH;
    g_world.planets[1].owner_h = kEgalCountryH;
    g_world.planets[2].owner_h = kSlaverCountryH;

    uint8_t col_e1[0x1278]{}, col_e2[0x1278]{}, col_s1[0x1278]{};
    const uint32_t h_ce1 = 0x01000011u, h_ce2 = 0x01000022u, h_cs1 = 0x01000033u;
    ColonySlaveEntry12 slv_entries[1] = { { 0u, 100, kSpeciesH } }; // 100 current slaves < 400 target

    *reinterpret_cast<uintptr_t**>(col_e1 + rva::kColonyVtableSubObjOff) = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(col_e1 + rva::kColonyHandleOff)         = h_ce1;
    *reinterpret_cast<uint64_t*>(col_e1 + rva::kColonyCoordOff)          = 1ULL;
    g_world.colony_pool.bind(h_ce1, col_e1);

    *reinterpret_cast<uintptr_t**>(col_e2 + rva::kColonyVtableSubObjOff) = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(col_e2 + rva::kColonyHandleOff)         = h_ce2;
    *reinterpret_cast<uint64_t*>(col_e2 + rva::kColonyCoordOff)          = 2ULL;
    g_world.colony_pool.bind(h_ce2, col_e2);

    *reinterpret_cast<uintptr_t**>(col_s1 + rva::kColonyVtableSubObjOff) = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(col_s1 + rva::kColonyHandleOff)         = h_cs1;
    *reinterpret_cast<uint64_t*>(col_s1 + rva::kColonyCoordOff)          = 3ULL;
    *reinterpret_cast<ColonySlaveEntry12**>(col_s1 + rva::kColonySlaveSpeciesDataOff) = slv_entries;
    *reinterpret_cast<int32_t*>(col_s1 + rva::kColonySlaveSpeciesCountOff)            = 1;
    g_world.colony_pool.bind(h_cs1, col_s1);

    uint8_t ruler_cat[0xa00]{}, worker_cat[0xa00]{};
    *reinterpret_cast<int32_t*>(ruler_cat + rva::kPopCategoryRankOff)  = 2; // > max_slave_rk (1)
    *reinterpret_cast<int32_t*>(worker_cat + rva::kPopCategoryRankOff) = 0; // <= max_slave_rk (1)

    const auto env = make_test_env(0u);
    mts::s8::configure_s8c_pop_daily_test_env(&env);
    g_world.reset_call_counters();

    // --- Case 4A: Ruler PopGroup on Slaver Guilds colony -> O(1) category rank skip ---
    {
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000100u, h_cs1, kSpeciesH, ruler_cat);
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgPopAmountOff) = 50;
        ref_p.clone_from(fast_p);

        mts::s8::test_invoke_pop_group_daily_prepass2(fast_p.pg, fast_p.sc);
        check(g_calls_calc_slaver.load() == 0u && g_calls_mod_lookup.load() == 0u,
              "S8C2 Ruler stratum skips 0x007486f0 and ModifierValueLookup in O(1)");
        ref_orig_daily_prepass2(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p), "S8C2 Ruler stratum matches reference bit-for-bit");
    }

    // --- Case 4B: 16 Worker PopGroups across 2 colonies of non-Slaver empire -> 1 ModifierValueLookup total! ---
    g_world.reset_call_counters();
    for (int i = 0; i < 16; ++i) {
        SyntheticPopPair fast_p{}, ref_p{};
        const uint32_t ch = (i < 8) ? h_ce1 : h_ce2;
        fast_p.init_defaults(0x01000200u + static_cast<uint32_t>(i), ch, kSpeciesH, worker_cat);
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgPopAmountOff) = 100;
        ref_p.clone_from(fast_p);

        mts::s8::test_invoke_pop_group_daily_prepass2(fast_p.pg, fast_p.sc);
        const uint64_t saved_lookups = g_calls_mod_lookup.load();
        const uint64_t saved_slavers = g_calls_calc_slaver.load();
        check(saved_lookups == 1u && saved_slavers == 0u,
              "S8C2 Country+Colony TLS cache amortizes ModifierValueLookup(0xae) to 1 call across empire");

        ref_orig_daily_prepass2(ref_p.pg, ref_p.sc);
        g_calls_mod_lookup.store(saved_lookups, std::memory_order_relaxed);
        g_calls_calc_slaver.store(saved_slavers, std::memory_order_relaxed);
        check(fast_p.equals_exact(ref_p), "S8C2 non-slaver cached Worker PopGroup matches reference");
    }

    // --- Case 4C: Active Slaver Guilds Worker PopGroup + Tick Rollover Civic Reform ---
    {
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000300u, h_cs1, kSpeciesH, worker_cat);
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgPopAmountOff) = 150; // 400 - 100 = 300 >= 150 -> enslaved!
        *reinterpret_cast<uint16_t*>(fast_p.sc + rva::kScratchDirtyMaskOff) = 0x0112u; // bits 1, 4, 8
        ref_p.clone_from(fast_p);

        mts::s8::test_invoke_pop_group_daily_prepass2(fast_p.pg, fast_p.sc);
        ref_orig_daily_prepass2(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p) &&
              (*reinterpret_cast<const uint16_t*>(fast_p.pg + rva::kPgFlagsOff) & 0x0004u) != 0u,
              "S8C2 active Slaver Guilds PopGroup sets enslavement flag 0x0004 identically to reference");

        // Advance date_ticks (24000 -> 24010) and reform Egalitarian country into Slaver Guilds!
        *reinterpret_cast<uint32_t*>(g_world.game_state + rva::kGameStateDateTicksOff) = 24010u;
        *reinterpret_cast<int32_t*>(egal_country + 0x100u)                              = 1000;
        *reinterpret_cast<int32_t**>(egal_country + rva::kCountryModIdsDataOff)         = slaver_mod_ids;
        *reinterpret_cast<int32_t*>(egal_country + rva::kCountryModIdsCountOff)         = 2;
        *reinterpret_cast<int64_t**>(egal_country + rva::kCountryModifierOff + 0x38u)   = slaver_mod_vals;

        fast_p.init_defaults(0x01000301u, h_ce1, kSpeciesH, worker_cat);
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgPopAmountOff) = 200;
        ref_p.clone_from(fast_p);

        mts::s8::test_invoke_pop_group_daily_prepass2(fast_p.pg, fast_p.sc);
        ref_orig_daily_prepass2(ref_p.pg, ref_p.sc);
        check(fast_p.equals_exact(ref_p) &&
              (*reinterpret_cast<const uint16_t*>(fast_p.pg + rva::kPgFlagsOff) & 0x0004u) != 0u,
              "S8C2 date_ticks rollover invalidates per-thread cache immediately on civic reform");
    }

    // --- Case 4D: Dirty stat propagation, bit 2 dirty, non-empty hash + timed modifiers ---
    {
        SyntheticPopPair fast_p{}, ref_p{};
        fast_p.init_defaults(0x01000310u, h_cs1, kSpeciesH, ruler_cat);
        *reinterpret_cast<int64_t*>(fast_p.sc + rva::kScratchStat0Off)          = 75000LL; // changed!
        *reinterpret_cast<int64_t*>(fast_p.sc + rva::kScratchStat4Off)          = 9999LL;
        *reinterpret_cast<int32_t*>(fast_p.sc + rva::kScratchHash1f0CountOff)   = 3;
        *reinterpret_cast<int32_t*>(fast_p.pg + rva::kPgTimedMods420SizeOff)    = 2;
        *reinterpret_cast<uint16_t*>(fast_p.sc + rva::kScratchDirtyMaskOff)     = 0x0004u; // bit 2
        ref_p.clone_from(fast_p);

        g_world.reset_call_counters();
        mts::s8::test_invoke_pop_group_daily_prepass2(fast_p.pg, fast_p.sc);
        const uint64_t fast_dirty_enqs = g_calls_mod_enq_dirty.load();

        g_world.reset_call_counters();
        ref_orig_daily_prepass2(ref_p.pg, ref_p.sc);
        const uint64_t ref_dirty_enqs = g_calls_mod_enq_dirty.load();

        check(fast_p.equals_exact(ref_p) && fast_dirty_enqs == ref_dirty_enqs && fast_dirty_enqs == 3u,
              "S8C2 dirty stats + timed mods + bit 2 matches reference CModifierNode dirty propagation 100%");
    }
}

// ============================================================================
// 5. Shadow Verification (`MTS_S8_DAILY_VERIFY`), 12-Thread Stress & JSON Audit
// ============================================================================
struct WorkerThreadCtx {
    uint32_t       colony_h   = 0;
    uint32_t       species_h  = 0;
    const uint8_t* worker_cat = nullptr;
    uint32_t       thread_idx = 0;
    uint32_t       iters      = 250;
};

DWORD WINAPI prepass2_stress_thread(LPVOID param) {
    const auto* ctx = static_cast<const WorkerThreadCtx*>(param);
    SyntheticPopPair p{};
    p.init_defaults(0x01010000u + ctx->thread_idx, ctx->colony_h, ctx->species_h, ctx->worker_cat);
    *reinterpret_cast<int32_t*>(p.pg + rva::kPgPopAmountOff) = 100;
    for (uint32_t i = 0; i < ctx->iters; ++i) {
        mts::s8::test_invoke_pop_group_daily_prepass2(p.pg, p.sc);
    }
    return 0;
}

void test_shadow_verifier_multithread_and_json() {
    g_world.init_base();
    g_world.planets.assign(1, MockPlanet{});

    const uint32_t kCountryH = 0x01000001u;
    const uint32_t kColonyH  = 0x01000002u;
    const uint32_t kJobH     = 0x01000003u;

    uint8_t country[0x3700]{};
    *reinterpret_cast<uintptr_t**>(country + rva::kCountryVtableSubObjOff) = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(country + rva::kCountryHandleOff)         = kCountryH;
    g_world.country_pool.bind(kCountryH, country);
    g_world.planets[0].owner_h = kCountryH;

    uint8_t colony[0x1278]{};
    *reinterpret_cast<uintptr_t**>(colony + rva::kColonyVtableSubObjOff) = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(colony + rva::kColonyHandleOff)         = kColonyH;
    *reinterpret_cast<uint64_t*>(colony + rva::kColonyCoordOff)          = 1ULL;
    g_world.colony_pool.bind(kColonyH, colony);

    uint8_t job[0x250]{};
    *reinterpret_cast<uintptr_t**>(job)                       = g_vt_valid_subobj;
    *reinterpret_cast<uint32_t*>(job + rva::kPopJobHandleOff) = kJobH;
    g_world.job_pool.bind(kJobH, job);

    uint8_t worker_cat[0xa00]{};
    *reinterpret_cast<int32_t*>(worker_cat + rva::kPopCategoryRankOff) = 0;

    // 5A. Positive shadow verification (`verify_limit = UINT64_MAX`): 0 mismatches!
    auto env = make_test_env((std::numeric_limits<uint64_t>::max)());
    mts::s8::configure_s8c_pop_daily_test_env(&env);

    SyntheticPopPair p{};
    p.init_defaults(0x01000500u, kColonyH, 0x01000004u, worker_cat);
    *reinterpret_cast<int32_t*>(p.pg + rva::kPgPopAmountOff) = 100;
    p.amts_1f0[0] = 100; p.keys_1f0[0] = kJobH;
    *reinterpret_cast<int32_t*>(p.pg + rva::kPgJob1f0AmtsSizeOff) = 1;
    *reinterpret_cast<int32_t*>(p.pg + rva::kPgJob1f0KeysSizeOff) = 1;
    p.amts_2b0[0] = 100; p.keys_2b0[0] = SJobKey16{ kJobH, 0u, nullptr };
    *reinterpret_cast<int32_t*>(p.pg + rva::kPgJob2b0AmtsSizeOff) = 1;
    *reinterpret_cast<int32_t*>(p.pg + rva::kPgJob2b0KeysSizeOff) = 1;

    mts::s8::test_invoke_pop_group_daily_prepass2(p.pg, p.sc);
    mts::s8::test_invoke_pop_group_daily_serial(p.pg, p.sc);

    auto st = mts::s8::get_s8c_pop_daily_stats();
    check(st.verify_checks == 2u && st.verify_mismatches == 0u,
          "MTS_S8_DAILY_VERIFY=1 positive shadow check passes with 0 mismatches");

    // 5B. Negative fault-injection test: confirm verifier catches & heals both S8C1 and S8C2 divergence
    g_inject_bad_serial_orig = true;
    mts::s8::test_invoke_pop_group_daily_serial(p.pg, p.sc);
    g_inject_bad_serial_orig = false;

    g_inject_bad_prepass2_orig = true;
    mts::s8::test_invoke_pop_group_daily_prepass2(p.pg, p.sc);
    g_inject_bad_prepass2_orig = false;

    st = mts::s8::get_s8c_pop_daily_stats();
    check(st.verify_checks == 4u && st.verify_mismatches == 2u,
          "MTS_S8_DAILY_VERIFY=1 fault injection immediately catches S8C1 + S8C2 divergence");

    // 5C. 12-Thread Concurrent Fast TEB TLS Stress Test
    env.verify_limit = 0u;
    mts::s8::configure_s8c_pop_daily_test_env(&env);

    constexpr uint32_t kThreads = 12u;
    constexpr uint32_t kIters   = 300u;
    HANDLE handles[kThreads]{};
    WorkerThreadCtx ctxs[kThreads]{};
    for (uint32_t t = 0; t < kThreads; ++t) {
        ctxs[t] = WorkerThreadCtx{ kColonyH, 0x01000004u, worker_cat, t, kIters };
        handles[t] = CreateThread(nullptr, 0, &prepass2_stress_thread, &ctxs[t], 0, nullptr);
        check(handles[t] != nullptr, "spawned worker stress thread");
    }
    WaitForMultipleObjects(kThreads, handles, TRUE, INFINITE);
    for (HANDLE h : handles) {
        if (h) CloseHandle(h);
    }

    st = mts::s8::get_s8c_pop_daily_stats();
    check(st.fast_teb_tls, "Fast TEB TLS (`gs:[0x1480 + tls_idx * 8]`) active on Windows x64");
    check(st.prepass2_calls == static_cast<uint64_t>(kThreads) * kIters &&
          st.prepass2_cached_noslaver_skips == static_cast<uint64_t>(kThreads) * kIters,
          "12-thread fast TEB TLS telemetry & per-thread Slaver cache exact without atomic RFO contention");

    // 5D. Standalone `{...}` JSON formatting check (enabled & disabled)
    char json_buf[2048] = {};
    size_t pos = 0;
    mts::s8::append_s8c_pop_daily_json(json_buf, sizeof(json_buf), &pos);
    check(pos > 20u && json_buf[0] == '{' && json_buf[pos - 1] == '}' &&
          std::strstr(json_buf, "\"enabled\": true") != nullptr &&
          std::strstr(json_buf, "\"serial_owner_country_elided\":") != nullptr &&
          std::strstr(json_buf, "\"s8c_pop_daily\"") == nullptr,
          "append_s8c_pop_daily_json emits standalone valid JSON object without outer key double-wrap");

    mts::s8::shutdown_s8c_pop_daily(false);
    pos = 0;
    json_buf[0] = '\0';
    mts::s8::append_s8c_pop_daily_json(json_buf, sizeof(json_buf), &pos);
    check(std::strcmp(json_buf, "{\"enabled\": false}") == 0,
          "append_s8c_pop_daily_json emits `{\"enabled\": false}` after shutdown");
}

} // namespace

int main() {
    std::printf("=== Stage 8C (opt_s8c_pop_daily) Unit & PE64 Verification Suite ===\n");
    test_verify_table_and_live_pe64();
    test_s8c1_daily_serial_paths();
    test_s8c2_daily_prepass2_paths();
    test_shadow_verifier_multithread_and_json();

    std::printf("=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
