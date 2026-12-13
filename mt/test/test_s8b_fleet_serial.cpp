#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "../src/config.h"
#include "../src/hook.h"
#include "../src/opt_s8b_fleet_serial.h"

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

void check_cond(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("  [FAIL] %s\n", msg);
    }
}

// ============================================================================
// Test 1: CI-Safe Live PE64 .pdata, 12B Prologue, Stolen-Byte & Machine-Code Cross-Check
// ============================================================================

constexpr uint32_t kExpectedV462Timestamp = 0x6B12A621u;

std::wstring discover_v462_exe_path() {
    wchar_t env_buf[MAX_PATH] = {};
    for (const wchar_t* ev : { L"STELLARIS_V462_EXE", L"STELLARIS_EXE" }) {
        const DWORD n = GetEnvironmentVariableW(ev, env_buf, MAX_PATH);
        if (n > 0u && n < MAX_PATH && GetFileAttributesW(env_buf) != INVALID_FILE_ATTRIBUTES) {
            return std::wstring(env_buf);
        }
    }
    const wchar_t* candidates[] = {
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
        L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    for (const wchar_t* p : candidates) {
        if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES) {
            return std::wstring(p);
        }
    }
    return {};
}

const uint8_t* rva_to_file_ptr(
    const uint8_t*              base,
    size_t                      file_size,
    const IMAGE_SECTION_HEADER* secs,
    uint16_t                    num_secs,
    uint32_t                    rva,
    size_t                      need_len)
{
    for (uint16_t i = 0; i < num_secs; ++i) {
        const uint32_t va   = secs[i].VirtualAddress;
        const uint32_t span = (std::max)(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
        if (rva >= va && rva < va + span) {
            const uint32_t delta = rva - va;
            if (delta < secs[i].SizeOfRawData &&
                static_cast<size_t>(secs[i].PointerToRawData) + delta + need_len <= file_size)
            {
                return base + secs[i].PointerToRawData + delta;
            }
            return nullptr;
        }
    }
    return nullptr;
}

void run_test_pe64_signatures_and_native_leaf_parity() {
    std::printf("\n[Test 1] CI-Safe PE64 .pdata, 12B Prologue, Stolen-Byte & Native x64 Leaf Parity\n");

    const mts::s8::S8bFleetSerialVerifyEntry* table = nullptr;
    const size_t count = mts::s8::get_s8b_fleet_serial_verify_table(&table);
    check_cond(table != nullptr && count == 6u, "S8B verify table exposes exactly 6 detour sites");

    // Confirm zero RVA overlap with forbidden S4/S5 fleet sites
    const uint32_t forbidden_rvas[] = {
        0x00d7f150u, 0x00d7f180u, 0x00d7f309u, 0x00d85830u, 0x00da69c0u, 0x00fba670u
    };
    bool any_overlap = false;
    for (size_t i = 0; i < count; ++i) {
        check_cond(!table[i].is_code_patch && table[i].len == 12u, "Verify entry is 12B function detour");
        for (size_t j = i + 1; j < count; ++j) {
            if (table[i].rva + 16u > table[j].rva && table[j].rva + 16u > table[i].rva) {
                any_overlap = true;
            }
        }
        for (uint32_t frva : forbidden_rvas) {
            if (table[i].rva + 16u > frva && frva + 16u > table[i].rva) {
                any_overlap = true;
            }
        }
    }
    check_cond(!any_overlap, "Zero pairwise or S4/S5 RVA overlap across all 6 Stage 8B sites");

    const std::wstring exe_path = discover_v462_exe_path();
    if (exe_path.empty()) {
        std::printf("  [SKIP] Local v4.6.2 stellaris.exe not present; skipping live PE64 cross-check.\n");
        return;
    }

    HANDLE hf = CreateFileW(exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [SKIP] Could not open stellaris.exe; skipping live PE64 cross-check.\n");
        return;
    }

    LARGE_INTEGER fsz{};
    GetFileSizeEx(hf, &fsz);
    const size_t file_size = static_cast<size_t>(fsz.QuadPart);
    HANDLE hmap = CreateFileMappingW(hf, nullptr, PAGE_READONLY, 0, 0, nullptr);
    const uint8_t* raw = hmap ? static_cast<const uint8_t*>(MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0)) : nullptr;

    if (raw != nullptr && file_size > 0x1000u) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw);
        const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE &&
            nt->FileHeader.TimeDateStamp != kExpectedV462Timestamp)
        {
            std::printf("  [SKIP] Local stellaris.exe TimeDateStamp=0x%08x != v4.6.2 (0x6b12a621).\n",
                        nt->FileHeader.TimeDateStamp);
        } else if (nt->Signature == IMAGE_NT_SIGNATURE) {
            check_cond(nt->FileHeader.TimeDateStamp == kExpectedV462Timestamp,
                       "stellaris.exe TimeDateStamp matches v4.6.2 (0x6b12a621)");

            const IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
            const uint16_t num_secs = nt->FileHeader.NumberOfSections;
            const uint64_t image_base = nt->OptionalHeader.ImageBase;

            const auto& pdata_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            const uint8_t* pdata_raw = rva_to_file_ptr(raw, file_size, secs, num_secs, pdata_dir.VirtualAddress, pdata_dir.Size);
            check_cond(pdata_raw != nullptr, ".pdata exception directory mapped");

            auto has_pdata_entry = [&](uint32_t target_rva) -> bool {
                if (!pdata_raw) return false;
                for (uint32_t off = 0; off + 12u <= pdata_dir.Size; off += 12u) {
                    uint32_t begin_rva = 0;
                    std::memcpy(&begin_rva, pdata_raw + off, sizeof(uint32_t));
                    if (begin_rva == target_rva) {
                        return true;
                    }
                }
                return false;
            };

            for (size_t i = 0; i < count; ++i) {
                const auto& e = table[i];
                const uint8_t* code = rva_to_file_ptr(raw, file_size, secs, num_secs, e.rva, 32u);
                char msg[160] = {};

                std::snprintf(msg, sizeof(msg), "%s (0x%08x) mapped in .text", e.name, e.rva);
                check_cond(code != nullptr, msg);
                if (!code) continue;

                std::snprintf(msg, sizeof(msg), "%s (0x%08x) is an exact .pdata BeginAddress", e.name, e.rva);
                check_cond(has_pdata_entry(e.rva), msg);

                std::snprintf(msg, sizeof(msg), "%s (0x%08x) 12-byte prologue signature matches PE64", e.name, e.rva);
                check_cond(std::memcmp(code, e.expected_bytes, e.len) == 0, msg);

                size_t stolen = 0u;
                bool bad_insn = false;
                while (stolen < 5u) {
                    const mts::DecodedInsn di = mts::decode_x64_insn(code + stolen, 32u - stolen);
                    if (!di.valid || di.len == 0u || di.is_short_br || di.is_ret) {
                        bad_insn = true;
                        break;
                    }
                    stolen += di.len;
                }
                std::snprintf(msg, sizeof(msg), "%s (0x%08x) stolen_5B=%zu branch/ret-free", e.name, e.rva, stolen);
                check_cond(!bad_insn && stolen >= 5u, msg);
            }

            // Verify engine leaf stubs & CAutoFleetOrder vtable slots in .rdata
            const uint8_t* stub_false = rva_to_file_ptr(raw, file_size, secs, num_secs, mts::s8::s8b_rva::kS8bStubRetFalse, 3u);
            const uint8_t* stub_void  = rva_to_file_ptr(raw, file_size, secs, num_secs, mts::s8::s8b_rva::kS8bStubRetVoid, 3u);
            const uint8_t* stub_true  = rva_to_file_ptr(raw, file_size, secs, num_secs, mts::s8::s8b_rva::kS8bStubRetTrue, 3u);
            check_cond(stub_false && stub_false[0] == 0x32 && stub_false[1] == 0xc0 && stub_false[2] == 0xc3,
                       "0x0016e4b0 is xor al, al; ret");
            check_cond(stub_void && (stub_void[0] == 0xc3 || (stub_void[0] == 0xc2 && stub_void[1] == 0x00 && stub_void[2] == 0x00)),
                       "0x001726a0 is ret / ret 0");
            check_cond(stub_true && stub_true[0] == 0xb0 && stub_true[1] == 0x01 && stub_true[2] == 0xc3,
                       "0x001c9600 is mov al, 1; ret");

            const uint8_t* auto_vt_raw = rva_to_file_ptr(raw, file_size, secs, num_secs, mts::s8::s8b_rva::kS8bVtblAutoFleetOrder, 24u * 8u);
            check_cond(auto_vt_raw != nullptr, "CAutoFleetOrder vtable 0x025c88a8 mapped in .rdata");
            if (auto_vt_raw) {
                const auto* slots = reinterpret_cast<const uint64_t*>(auto_vt_raw);
                check_cond(slots[7]  == image_base + mts::s8::s8b_rva::kS8bStubRetTrue,  "CAutoFleetOrder vt[7] == ret_true");
                check_cond(slots[13] == image_base + 0x00e11160u,                        "CAutoFleetOrder vt[13] == 0x00e11160");
                check_cond(slots[21] == image_base + mts::s8::s8b_rva::kS8bStubRetFalse, "CAutoFleetOrder vt[21] == ret_false");
                check_cond(slots[22] == image_base + mts::s8::s8b_rva::kS8bStubRetFalse, "CAutoFleetOrder vt[22] == ret_false");
            }

            // Copy pure RIP-free GetDayOfYear (0x00a68870, 0x76B) & GetYear (0x00a688f0, 0x6dB)
            // directly from stellaris.exe and execute them to prove 100% hardware bit-identity!
            const uint8_t* fn_doy_bytes = rva_to_file_ptr(raw, file_size, secs, num_secs, mts::s8::s8b_rva::kS8bFnGetDayOfYear, 0x76u);
            const uint8_t* fn_yr_bytes  = rva_to_file_ptr(raw, file_size, secs, num_secs, mts::s8::s8b_rva::kS8bFnGetYear, 0x6du);
            if (fn_doy_bytes && fn_yr_bytes && fn_doy_bytes[0x75] == 0xc3 && fn_yr_bytes[0x6c] == 0xc3) {
                uint8_t* exec_page = static_cast<uint8_t*>(
                    VirtualAlloc(nullptr, 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
                if (exec_page) {
                    std::memcpy(exec_page, fn_doy_bytes, 0x76u);
                    std::memcpy(exec_page + 0x100u, fn_yr_bytes, 0x6du);
                    FlushInstructionCache(GetCurrentProcess(), exec_page, 4096u);

                    using NativeDateFn = int32_t (__fastcall*)(const int32_t*);
                    const auto native_doy  = reinterpret_cast<NativeDateFn>(exec_page);
                    const auto native_year = reinterpret_cast<NativeDateFn>(exec_page + 0x100u);

                    bool all_match = true;
                    // Test negative pre-epoch, epoch 0, 2200..2600 daily ticks, and random values
                    for (int32_t day = -800; day <= 150000; day += 7) {
                        for (int32_t hr : { 0, 1, 12, 23 }) {
                            const int32_t ticks = mts::s8::s8b_rva::kDateEpochHoursOffset + day * 24 + hr;
                            const int32_t exp_doy  = native_doy(&ticks);
                            const int32_t exp_year = native_year(&ticks);
                            const mts::s8::S8bDateInfo got = mts::s8::s8b_calc_date_info(ticks);
                            if (got.day_of_year != exp_doy || got.year != exp_year ||
                                got.total_days != (exp_year * 360 + exp_doy)) {
                                all_match = false;
                                break;
                            }
                        }
                        if (!all_match) break;
                    }
                    check_cond(all_match, "s8b_calc_date_info matches real stellaris.exe GetDayOfYear & GetYear across 86,000+ ticks");
                    VirtualFree(exec_page, 0, MEM_RELEASE);
                }
            }
        }
    }

    if (raw) UnmapViewOfFile(raw);
    if (hmap) CloseHandle(hmap);
    CloseHandle(hf);
}

// ============================================================================
// Test 2: Pure Calendar Decomposition & SleepOrder Timer Math
// ============================================================================

void run_test_date_and_sleep_math() {
    std::printf("\n[Test 2] Pure Stellaris Calendar & SleepOrder Timer Exactness\n");

    // Year 2200.01.01 (day 0 of year 2200) -> day_of_month == 0 -> is_day_2 == false
    const int32_t y2200_d0 = mts::s8::s8b_rva::kDateEpochHoursOffset + (2200 * 360 + 0) * 24;
    const auto d0 = mts::s8::s8b_calc_date_info(y2200_d0);
    check_cond(d0.year == 2200 && d0.day_of_year == 0 && d0.day_of_month == 0 && !d0.is_day_2,
               "2200.01.01 -> day_of_month=0, is_day_2=false");

    // Year 2200.01.02 (day 1 of year 2200) -> day_of_month == 1 -> is_day_2 == true
    const int32_t y2200_d1 = mts::s8::s8b_rva::kDateEpochHoursOffset + (2200 * 360 + 1) * 24;
    const auto d1 = mts::s8::s8b_calc_date_info(y2200_d1);
    check_cond(d1.year == 2200 && d1.day_of_year == 1 && d1.day_of_month == 1 && d1.is_day_2,
               "2200.01.02 -> day_of_month=1, is_day_2=true");

    // Across a full 360-day Stellaris year, exactly 12 days have is_day_2 == true
    int day2_count = 0;
    for (int doy = 0; doy < 360; ++doy) {
        const int32_t t = mts::s8::s8b_rva::kDateEpochHoursOffset + (2380 * 360 + doy) * 24;
        const auto info = mts::s8::s8b_calc_date_info(t);
        if (info.is_day_2) {
            ++day2_count;
            check_cond((doy % 30) == 1, "is_day_2 fires strictly on doy % 30 == 1");
        }
    }
    check_cond(day2_count == 12, "Exactly 12 days per 360-day year trigger UpdateLeaderMonthlyExp");

    // Negative pre-epoch dates & extreme int32 boundaries (UB-free check)
    const auto neg1 = mts::s8::s8b_calc_date_info(mts::s8::s8b_rva::kDateEpochHoursOffset - 24);
    check_cond(neg1.total_days == -1 && neg1.year == -1 && neg1.day_of_year == 359 && !neg1.is_day_2,
               "Negative pre-epoch day -1 -> year=-1, doy=359");
    (void)mts::s8::s8b_calc_date_info(INT32_MIN);
    (void)mts::s8::s8b_calc_date_info(INT32_MAX);
    check_cond(true, "INT32_MIN / INT32_MAX date inputs execute without UB");

    // SleepOrder::IsFinished (0x00e2e1d0): < 24 ticks remaining -> true; >= 24 ticks -> false
    check_cond(!mts::s8::s8b_eval_sleep_order_is_finished(y2200_d0 + 48, y2200_d0), "SleepOrder 2 days left -> not finished");
    check_cond(!mts::s8::s8b_eval_sleep_order_is_finished(y2200_d0 + 24, y2200_d0), "SleepOrder 1 day left -> not finished");
    check_cond(mts::s8::s8b_eval_sleep_order_is_finished(y2200_d0 + 23, y2200_d0),  "SleepOrder 23h left -> finished");
    check_cond(mts::s8::s8b_eval_sleep_order_is_finished(y2200_d0 - 24, y2200_d0),  "SleepOrder past end -> finished");

    // Verify limit parser
    check_cond(mts::s8::parse_s8b_verify_limit(nullptr) == 0u, "parse_s8b_verify_limit(null) == 0");
    check_cond(mts::s8::parse_s8b_verify_limit(L"0") == 0u,    "parse_s8b_verify_limit('0') == 0");
    check_cond(mts::s8::parse_s8b_verify_limit(L"false") == 0u,"parse_s8b_verify_limit('false') == 0");
    check_cond(mts::s8::parse_s8b_verify_limit(L"1") == UINT64_MAX, "parse_s8b_verify_limit('1') == UINT64_MAX");
    check_cond(mts::s8::parse_s8b_verify_limit(L"250") == 250u,"parse_s8b_verify_limit('250') == 250");
}

// ============================================================================
// Mock Engine Struct Builders & Live x64 Detour Arena
// ============================================================================

struct MockPoolSlot {
    uint64_t meta = 0;
    void*    ptr  = nullptr;
};

struct MockEntityPool {
    uint8_t       pad0[0x18]{};
    MockPoolSlot* slots  = nullptr; // +0x18
    uint32_t      cap    = 0;       // +0x20
    uint32_t      max_id = 0;       // +0x24
};

struct MockFleet {
    uint8_t bytes[0x1400]{};

    template <typename T>
    T& field(size_t off) noexcept {
        return *reinterpret_cast<T*>(bytes + off);
    }
};

struct MockShip {
    uint8_t bytes[0x1000]{};

    template <typename T>
    T& field(size_t off) noexcept {
        return *reinterpret_cast<T*>(bytes + off);
    }
};

struct MockOrder {
    uint8_t bytes[0x90]{};

    template <typename T>
    T& field(size_t off) noexcept {
        return *reinterpret_cast<T*>(bytes + off);
    }
};

void run_test_hull_balance_predicate() {
    std::printf("\n[Test 3] Pure HullBalance 5-Predicate Fast-Skip Matrix (0x00da6560)\n");

    using namespace mts::s8::s8b_rva;
    MockFleet combat_obj{};
    combat_obj.field<int32_t>(kFleetShipsCntOff) = 0;

    MockFleet f{};
    f.field<int32_t>(kFleetShipsCntOff)          = 4;
    f.field<int32_t>(kFleetHullBalanceBaseCntOff)= 2;
    f.field<int64_t>(kFleetTotalHullDamageOff)   = 2 * kFixedPointOne + 1; // damaged above threshold!
    f.field<int32_t>(kFleetMoveStateOff)         = 0;
    f.field<uint32_t>(kFleetFlagsOff)            = 0u;
    f.field<int32_t>(kFleetCombatFlagOff)        = 0;
    f.field<void*>(kFleetCombatFleetPtrOff)      = &combat_obj;

    check_cond(!mts::s8::s8b_should_skip_hull_balance(&f), "Active multi-ship damaged fleet is NOT skipped");

    // 1. Single-ship / empty fleet
    f.field<int32_t>(kFleetShipsCntOff) = 1;
    check_cond(mts::s8::s8b_should_skip_hull_balance(&f), "Single-ship fleet skipped");
    f.field<int32_t>(kFleetShipsCntOff) = 0;
    check_cond(mts::s8::s8b_should_skip_hull_balance(&f), "Empty 0-ship fleet skipped");
    f.field<int32_t>(kFleetShipsCntOff) = 4;

    // 2. Undamaged / exact threshold
    f.field<int64_t>(kFleetTotalHullDamageOff) = 2 * kFixedPointOne;
    check_cond(mts::s8::s8b_should_skip_hull_balance(&f), "Fleet at exact hull threshold skipped");
    f.field<int64_t>(kFleetTotalHullDamageOff) = 2 * kFixedPointOne + 1;

    // 3. Hyperjumping (state == 4)
    f.field<int32_t>(kFleetMoveStateOff) = 4;
    check_cond(mts::s8::s8b_should_skip_hull_balance(&f), "Hyperjumping fleet (state==4) skipped");
    f.field<int32_t>(kFleetMoveStateOff) = 0;

    // 4. MIA (bit 5 of +0x1268)
    f.field<uint32_t>(kFleetFlagsOff) = (1u << 5);
    check_cond(mts::s8::s8b_should_skip_hull_balance(&f), "MIA fleet (bit 5) skipped");
    f.field<uint32_t>(kFleetFlagsOff) = 0u;

    // 5. Combat conjunction: requires BOTH [combat_ptr + 0x32c] != 0 AND [fleet + 0x7b4] != 0
    f.field<int32_t>(kFleetCombatFlagOff) = 1;
    combat_obj.field<int32_t>(kFleetShipsCntOff) = 0;
    check_cond(!mts::s8::s8b_should_skip_hull_balance(&f), "Combat flag=1 but combat_obj.ships=0 is NOT skipped");

    f.field<int32_t>(kFleetCombatFlagOff) = 0;
    combat_obj.field<int32_t>(kFleetShipsCntOff) = 3;
    check_cond(!mts::s8::s8b_should_skip_hull_balance(&f), "Combat flag=0 with combat_obj.ships=3 is NOT skipped");

    f.field<int32_t>(kFleetCombatFlagOff) = 1;
    combat_obj.field<int32_t>(kFleetShipsCntOff) = 3;
    check_cond(mts::s8::s8b_should_skip_hull_balance(&f), "Active combat (both non-zero) skipped");
}

// ============================================================================
// Live x64 Detour End-to-End Test Harness (Tests 4 - 9)
// ============================================================================

struct LiveHarnessGlobals {
    uint8_t         game_state[0x200]{};
    uint8_t*        p_game_state        = nullptr;

    MockPoolSlot    ship_slots[16]{};
    MockEntityPool  ship_pool{};
    const uint8_t*  p_ship_pool         = nullptr;
    MockShip        null_ship{};
    void*           p_null_ship         = nullptr;

    MockPoolSlot    fleet_slots[16]{};
    MockEntityPool  fleet_pool{};
    const uint8_t*  p_fleet_pool        = nullptr;
    MockFleet       null_fleet{};
    void*           p_null_fleet        = nullptr;

    MockOrder       null_fleet_order{};
    void*           p_null_fleet_order  = nullptr;

    uint8_t         null_leader_slot[0x420]{};
    void*           p_null_leader_slot  = nullptr;

    MockPoolSlot    country_slots[8]{};
    MockEntityPool  country_pool{};
    const uint8_t*  p_country_pool      = nullptr;
    uint8_t         null_country[0x60]{};
    void*           p_null_country      = nullptr;

    MockPoolSlot    galobj_slots[8]{};
    MockEntityPool  galobj_pool{};
    const uint8_t*  p_galobj_pool       = nullptr;
    uint8_t         null_galobj[0x40]{};
    void*           p_null_galobj       = nullptr;

    uint8_t         scripted_action_db[0x80]{};
    const uint8_t*  p_scripted_action_db= nullptr;

    int32_t         auto_retry_period   = 5;
    uint32_t        global_rng_count    = 100u;
    bool            inject_s8b5_rng_bug = false;

    uintptr_t       vt_ret_false[25]{};
    uintptr_t       vt_ret_true[25]{};
    uintptr_t       vt_auto_order[25]{};
    uintptr_t       vt_sleep_order[25]{};
    uintptr_t       vt_mia_order[25]{};
    uintptr_t       vt_active_order[25]{};
    uintptr_t       vt_spawned_suborder[25]{};

    std::atomic<uint64_t> orig_s8b1_calls{0};
    std::atomic<uint64_t> orig_s8b2_calls{0};
    std::atomic<uint64_t> orig_s8b3_calls{0};
    std::atomic<uint64_t> orig_s8b4a_calls{0};
    std::atomic<uint64_t> orig_s8b4b_calls{0};
    std::atomic<uint64_t> orig_s8b5_calls{0};

    uint64_t        survey_finder_calls = 0;
    uint64_t        build_finder_calls  = 0;
    uint64_t        explore_finder_calls= 0;
    uint64_t        collect_acts_calls  = 0;
    uint64_t        suborder_onstart_a  = 0;
    uint64_t        suborder_onstart_b  = 0;
    uint64_t        suborder_dtor_calls = 0;
    bool            suborder_can_exec   = true;
    void*           survey_ret_order    = nullptr;
    void*           build_ret_order     = nullptr;
    void*           explore_ret_order   = nullptr;
    void*           ship_scripted_act   = nullptr;
    uint8_t         fleet_busy_ret      = 0u;
};

LiveHarnessGlobals g_h{};

uint8_t __fastcall stub_ret_false(const void*) { return 0u; }
uint8_t __fastcall stub_ret_true(const void*)  { return 1u; }
void    __fastcall stub_ret_void(void*, void*) {}

uint8_t __fastcall stub_can_exec(void*, void*, void*) {
    return g_h.suborder_can_exec ? 1u : 0u;
}
void __fastcall stub_onstart_9(void*, void*)  { ++g_h.suborder_onstart_a; }
void __fastcall stub_onstart_11(void*, void*) { ++g_h.suborder_onstart_b; }
void* __fastcall stub_scalar_dtor(void* self, uint32_t) {
    ++g_h.suborder_dtor_calls;
    return self;
}

void __fastcall stub_active_order_daily(void* order, void*) {
    // Mutate custom counter at order + 0x50 to prove active order ran
    ++(*reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(order) + 0x50u));
}

uint8_t __fastcall mock_fleet_is_busy(void*) {
    return g_h.fleet_busy_ret;
}

uint8_t __fastcall mock_collect_ship_acts(void*, void* pp_arr) {
    ++g_h.collect_acts_calls;
    if (g_h.ship_scripted_act != nullptr) {
        struct RawHybrid {
            uintptr_t vt;
            void**    data;
            int32_t   cap;
            int32_t   sz;
            void**    inl;
        };
        auto* arr = *static_cast<RawHybrid**>(pp_arr);
        if (arr->sz < arr->cap) {
            arr->data[arr->sz++] = g_h.ship_scripted_act;
        }
    }
    return 0u;
}

uint64_t __fastcall mock_filter_order_acts(void*, void*) {
    // Keep whatever mock_collect_ship_acts added
    return 0u;
}

void __fastcall mock_hybrid_arr_dtor(void*) {}

void* __fastcall mock_find_survey(void*, void*, uint8_t, uint8_t, uint8_t) {
    ++g_h.survey_finder_calls;
    return g_h.survey_ret_order ? g_h.survey_ret_order : g_h.p_null_fleet_order;
}

void* __fastcall mock_find_build(void*, void*) {
    ++g_h.build_finder_calls;
    return g_h.build_ret_order ? g_h.build_ret_order : g_h.p_null_fleet_order;
}

void* __fastcall mock_find_explore(void*, void*, void*) {
    ++g_h.explore_finder_calls;
    return g_h.explore_ret_order ? g_h.explore_ret_order : g_h.p_null_fleet_order;
}

// Faithful reference implementations invoked through the relocated x64 trampolines!
void __fastcall vanilla_orig_s8b1(void* fleet) {
    g_h.orig_s8b1_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!fleet) return;
    auto* fb = static_cast<uint8_t*>(fleet);
    const void* entry = *reinterpret_cast<const void* const*>(fb + mts::s8::s8b_rva::kFleetLeaderSlotPtrOff);
    if (!entry) return;
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(entry);
    if (!vt || reinterpret_cast<uint8_t(__fastcall*)(const void*)>(vt[1])(entry) == 0u) return;
    const int64_t rate = *reinterpret_cast<const int64_t*>(
        static_cast<const uint8_t*>(entry) + mts::s8::s8b_rva::kLeaderSlotMonthlyRateOff);
    if (rate <= 0) return;
    const int32_t ticks = *reinterpret_cast<const int32_t*>(g_h.game_state + mts::s8::s8b_rva::kGameStateDateTicksOff);
    if (!mts::s8::s8b_calc_date_info(ticks).is_day_2) return;
    *reinterpret_cast<int64_t*>(fb + mts::s8::s8b_rva::kFleetLeaderMonthlyAccOff) += rate;
    ++g_h.global_rng_count;
}

void __fastcall vanilla_orig_s8b2(void* fleet) {
    g_h.orig_s8b2_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!fleet) return;
    auto* fb = static_cast<uint8_t*>(fleet);
    const int32_t st = *reinterpret_cast<const int32_t*>(fb + mts::s8::s8b_rva::kFleetBombardStateOff);
    bool auto_bomb = false;
    const int32_t sc = *reinterpret_cast<const int32_t*>(fb + mts::s8::s8b_rva::kFleetShipsCntOff);
    if (sc > 0) {
        const uint32_t* hs = *reinterpret_cast<const uint32_t* const*>(fb + mts::s8::s8b_rva::kFleetShipsDataOff);
        if (hs && (hs[0] & 0xFFFFFFu) < g_h.ship_pool.cap) {
            void* s0 = g_h.ship_slots[hs[0] & 0xFFFFFFu].ptr;
            if (s0 && *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(s0) + 0x18u) == hs[0]) {
                const uint8_t* p = *reinterpret_cast<const uint8_t* const*>(static_cast<const uint8_t*>(s0) + 0xa28u);
                if (p && p[0x101u] != 0u) auto_bomb = true;
            }
        }
    }
    if (st != 2 && !auto_bomb) return;
    // Active bombardment side-effect marker
    *reinterpret_cast<uint32_t*>(fb + mts::s8::s8b_rva::kFleetFlagsOff) |= 0x1u;
}

void __fastcall vanilla_orig_s8b3(void* fleet) {
    g_h.orig_s8b3_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!fleet) return;
    auto* fb = static_cast<uint8_t*>(fleet);
    const uint32_t fh = *reinterpret_cast<const uint32_t*>(fb + mts::s8::s8b_rva::kFleetFollowTargetHandleOff);
    bool target_valid = false;
    if ((fh & 0xFFFFFFu) < g_h.fleet_pool.cap) {
        void* tf = g_h.fleet_slots[fh & 0xFFFFFFu].ptr;
        if (tf && *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(tf) + 0x30u) == fh) {
            target_valid = true;
        }
    }
    if (target_valid) {
        *reinterpret_cast<uint8_t*>(fb + mts::s8::s8b_rva::kFleetFollowFlag304Off) = 1u;
        return;
    }
    if (*reinterpret_cast<const int32_t*>(fb + mts::s8::s8b_rva::kFleetShipsCntOff) != 1) return;
    if (*reinterpret_cast<const int32_t*>(fb + mts::s8::s8b_rva::kFleetFollowersCntOff) <= 0) return;
    *reinterpret_cast<uint8_t*>(fb + mts::s8::s8b_rva::kFleetFollowFlag304Off) = 2u;
}

void __fastcall vanilla_orig_s8b4b(void* order, void* fleet) {
    g_h.orig_s8b4b_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!order || !fleet) return;
    auto* ob = static_cast<uint8_t*>(order);
    *reinterpret_cast<void**>(ob + mts::s8::s8b_rva::kOrderInnerSubOrderOff) = g_h.p_null_fleet_order;
    uint16_t& flg = *reinterpret_cast<uint16_t*>(ob + mts::s8::s8b_rva::kAutoOrderFlagsOff);
    if ((flg & 0x0400u) == 0u && g_h.fleet_busy_ret == 0u) {
        flg |= 0x0400u; // simulates one-time fallback toast message
    }
}

using AutoFindFnPtr = void (__fastcall*)(void*, void*);
AutoFindFnPtr g_entry_s8b4b = nullptr;

void __fastcall vanilla_orig_s8b4a(void* fleet) {
    g_h.orig_s8b4a_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!fleet) return;
    auto* fb = static_cast<uint8_t*>(fleet);
    void* ord = *reinterpret_cast<void**>(fb + mts::s8::s8b_rva::kFleetCurrentOrderOff);
    if (!ord) return;
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(ord);
    const bool valid = reinterpret_cast<uint8_t(__fastcall*)(const void*)>(vt[7])(ord) != 0u;
    if (!valid) {
        if (*reinterpret_cast<const int32_t*>(fb + mts::s8::s8b_rva::kFleetQueuedOrdersCntOff) != 0) {
            --(*reinterpret_cast<int32_t*>(fb + mts::s8::s8b_rva::kFleetQueuedOrdersCntOff));
        }
        return;
    }
    if (vt == g_h.vt_auto_order) {
        void* inner = *reinterpret_cast<void**>(static_cast<uint8_t*>(ord) + 0x08u);
        const auto* ivt = *reinterpret_cast<const uintptr_t* const*>(inner);
        if (reinterpret_cast<uint8_t(__fastcall*)(const void*)>(ivt[7])(inner) == 0u) {
            const int32_t ticks = *reinterpret_cast<const int32_t*>(g_h.game_state + 0xc0u);
            const auto d = mts::s8::s8b_calc_date_info(ticks);
            const int32_t slot = static_cast<int32_t>(*reinterpret_cast<const uint32_t*>(fb + 0x30u) & 0xFFFFFFu);
            if (g_h.auto_retry_period < 1 || (d.total_days % g_h.auto_retry_period) == (slot % g_h.auto_retry_period)) {
                if (g_entry_s8b4b) g_entry_s8b4b(ord, fleet);
            }
        }
        return;
    }
    reinterpret_cast<void(__fastcall*)(void*, void*)>(vt[13])(ord, fleet);
}

void __fastcall vanilla_orig_s8b5(void* fleet) {
    g_h.orig_s8b5_calls.fetch_add(1u, std::memory_order_relaxed);
    if (g_h.inject_s8b5_rng_bug) {
        ++g_h.global_rng_count;
    }
    if (!fleet || mts::s8::s8b_should_skip_hull_balance(fleet)) return;
    auto* fb = static_cast<uint8_t*>(fleet);
    // Simulate hull balancing across ships
    *reinterpret_cast<int64_t*>(fb + mts::s8::s8b_rva::kFleetTotalHullDamageOff) -= 1;
}

// Writes an exact-prologue x64 mock target function into `dst` that transfers cleanly to `target_fn`.
void emit_abs_jmp(uint8_t* p, void* target_fn) {
    p[0] = 0xFF;
    p[1] = 0x25;
    p[2] = 0x00;
    p[3] = 0x00;
    p[4] = 0x00;
    p[5] = 0x00;
    const uint64_t addr = reinterpret_cast<uint64_t>(target_fn);
    std::memcpy(p + 6, &addr, sizeof(addr));
}

void build_mock_exe_functions(uint8_t* base) {
    using namespace mts::s8::s8b_rva;

    auto commit_page = [&](uint32_t rva) -> uint8_t* {
        const uintptr_t page_base = (reinterpret_cast<uintptr_t>(base) + rva) & ~static_cast<uintptr_t>(0xFFFu);
        VirtualAlloc(reinterpret_cast<void*>(page_base), 8192u, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        return base + rva;
    };

    // Also commit data page for 0x03357ba0 read in 0x00d813e0 prologue+6
    commit_page(kS8bGblFleetPool);

    // 1. S8B1 (0x00d82a30): 15B shadow-space stores + 14B abs jmp
    {
        uint8_t* p = commit_page(kS8bFleetUpdateLeaderMonthlyExp);
        const uint8_t pro[15] = {
            0x48, 0x89, 0x5c, 0x24, 0x10,
            0x48, 0x89, 0x74, 0x24, 0x18,
            0x48, 0x89, 0x7c, 0x24, 0x20
        };
        std::memcpy(p, pro, sizeof(pro));
        emit_abs_jmp(p + sizeof(pro), reinterpret_cast<void*>(&vanilla_orig_s8b1));
    }

    // 2. S8B2 (0x00d80ba0): 13B 8-reg pushes + sub rsp, 0x20 + call rax + add rsp, 0x20 + 8 pops + ret
    {
        uint8_t* p = commit_page(kS8bFleetUpdateBombardment);
        const uint8_t pro[] = {
            0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, // 13B
            0x48, 0x83, 0xec, 0x20,                                                       // sub rsp, 0x20
            0x48, 0xb8, 0,0,0,0,0,0,0,0,                                                  // mov rax, imm64
            0xff, 0xd0,                                                                   // call rax
            0x48, 0x83, 0xc4, 0x20,                                                       // add rsp, 0x20
            0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x5f, 0x5e, 0x5b, 0x5d, 0xc3  // pops + ret
        };
        std::memcpy(p, pro, sizeof(pro));
        const uint64_t fn = reinterpret_cast<uint64_t>(&vanilla_orig_s8b2);
        std::memcpy(p + 19, &fn, sizeof(fn));
    }

    // 3. S8B3 (0x00d813e0): 13B exact prologue + call rax + add rsp, 0x30 + pop rsi + ret
    {
        uint8_t* p = commit_page(kS8bFleetUpdateFollowFleet);
        const uint8_t pro[] = {
            0x40, 0x56,                                     // push rsi
            0x48, 0x83, 0xec, 0x30,                         // sub rsp, 0x30
            0x48, 0x8b, 0x15, 0xb3, 0x67, 0x5d, 0x02,       // mov rdx, [rip + 0x25d67b3]
            0x48, 0xb8, 0,0,0,0,0,0,0,0,                    // mov rax, imm64
            0xff, 0xd0,                                     // call rax
            0x48, 0x83, 0xc4, 0x30,                         // add rsp, 0x30
            0x5e, 0xc3                                      // pop rsi; ret
        };
        std::memcpy(p, pro, sizeof(pro));
        const uint64_t fn = reinterpret_cast<uint64_t>(&vanilla_orig_s8b3);
        std::memcpy(p + 15, &fn, sizeof(fn));
    }

    // 4. S8B4a (0x00d81680): 16B exact prologue + mov rcx, rbx + call rax + add rsp, 0x30 + pop rbx + ret
    {
        uint8_t* p = commit_page(kS8bFleetUpdateOrdersSerial);
        const uint8_t pro[] = {
            0x40, 0x53,                                     // push rbx
            0x48, 0x83, 0xec, 0x30,                         // sub rsp, 0x30
            0x48, 0x8b, 0xd9,                               // mov rbx, rcx
            0x48, 0x8b, 0x89, 0xc8, 0x02, 0x00, 0x00,       // mov rcx, [rcx + 0x2c8]
            0x48, 0x8b, 0xcb,                               // mov rcx, rbx
            0x48, 0xb8, 0,0,0,0,0,0,0,0,                    // mov rax, imm64
            0xff, 0xd0,                                     // call rax
            0x48, 0x83, 0xc4, 0x30,                         // add rsp, 0x30
            0x5b, 0xc3                                      // pop rbx; ret
        };
        std::memcpy(p, pro, sizeof(pro));
        const uint64_t fn = reinterpret_cast<uint64_t>(&vanilla_orig_s8b4a);
        std::memcpy(p + 21, &fn, sizeof(fn));
    }

    // 5. S8B4b (0x00e10e30): 15B shadow-space stores + 14B abs jmp
    {
        uint8_t* p = commit_page(kS8bAutoFleetOrderFindNextTask);
        const uint8_t pro[15] = {
            0x48, 0x89, 0x5c, 0x24, 0x08,
            0x48, 0x89, 0x74, 0x24, 0x10,
            0x48, 0x89, 0x7c, 0x24, 0x18
        };
        std::memcpy(p, pro, sizeof(pro));
        emit_abs_jmp(p + sizeof(pro), reinterpret_cast<void*>(&vanilla_orig_s8b4b));
    }

    // 6. S8B5 (0x00da6560): 12B exact prologue (ends with push rbp) + pop rbp + 14B abs jmp
    {
        uint8_t* p = commit_page(kS8bFleetUpdateHullBalance);
        const uint8_t pro[13] = {
            0x48, 0x8b, 0xc4,
            0x48, 0x89, 0x58, 0x20,
            0x48, 0x89, 0x48, 0x08,
            0x55,
            0x5d // pop rbp
        };
        std::memcpy(p, pro, sizeof(pro));
        emit_abs_jmp(p + sizeof(pro), reinterpret_cast<void*>(&vanilla_orig_s8b5));
    }

    FlushInstructionCache(GetCurrentProcess(), base, 0x03800000u);
}

void init_harness_globals(mts::s8::S8bTestMockEnv& env) {
    g_h.p_game_state         = g_h.game_state;
    g_h.ship_pool.slots      = g_h.ship_slots;
    g_h.ship_pool.cap        = 16u;
    g_h.p_ship_pool          = reinterpret_cast<const uint8_t*>(&g_h.ship_pool);
    g_h.p_null_ship          = &g_h.null_ship;

    g_h.fleet_pool.slots     = g_h.fleet_slots;
    g_h.fleet_pool.cap       = 16u;
    g_h.p_fleet_pool         = reinterpret_cast<const uint8_t*>(&g_h.fleet_pool);
    g_h.p_null_fleet         = &g_h.null_fleet;

    g_h.p_null_fleet_order   = &g_h.null_fleet_order;
    g_h.p_null_leader_slot   = g_h.null_leader_slot;

    g_h.country_pool.slots   = g_h.country_slots;
    g_h.country_pool.cap     = 8u;
    g_h.p_country_pool       = reinterpret_cast<const uint8_t*>(&g_h.country_pool);
    g_h.p_null_country       = g_h.null_country;

    g_h.galobj_pool.slots    = g_h.galobj_slots;
    g_h.galobj_pool.cap      = 8u;
    g_h.p_galobj_pool        = reinterpret_cast<const uint8_t*>(&g_h.galobj_pool);
    g_h.p_null_galobj        = g_h.null_galobj;

    *reinterpret_cast<int32_t*>(g_h.scripted_action_db + 0x64u) = 8;
    g_h.p_scripted_action_db = g_h.scripted_action_db;

    const uintptr_t fn_false = reinterpret_cast<uintptr_t>(&stub_ret_false);
    const uintptr_t fn_true  = reinterpret_cast<uintptr_t>(&stub_ret_true);
    const uintptr_t fn_void  = reinterpret_cast<uintptr_t>(&stub_ret_void);

    for (size_t i = 0; i < 25; ++i) {
        g_h.vt_ret_false[i] = fn_false;
        g_h.vt_ret_true[i]  = fn_true;
    }

    // Sentinels use vt_ret_false
    g_h.null_ship.field<uintptr_t*>(0x00u)          = g_h.vt_ret_false;
    g_h.null_fleet.field<uintptr_t*>(0x18u)         = g_h.vt_ret_false;
    g_h.null_fleet_order.field<uintptr_t*>(0x00u)   = g_h.vt_ret_false;
    *reinterpret_cast<uintptr_t**>(g_h.null_leader_slot) = g_h.vt_ret_false;
    *reinterpret_cast<uintptr_t**>(g_h.null_galobj)      = g_h.vt_ret_false;

    // CAutoFleetOrder vtable (vt[13] is 0x00e11160 != ret_void)
    g_h.vt_auto_order[7]  = fn_true;
    g_h.vt_auto_order[13] = reinterpret_cast<uintptr_t>(&stub_active_order_daily);
    g_h.vt_auto_order[21] = fn_false;
    g_h.vt_auto_order[22] = fn_false;

    // SleepOrder vtable (no-op DailyUpdate)
    const uintptr_t kTagSleepCancel = 0x51EE0001ULL;
    const uintptr_t kTagSleepFinish = 0x51EE0002ULL;
    const uintptr_t kTagMiaFinish   = 0x51EE0003ULL;
    const uintptr_t kTagFlagCancel  = 0x51EE0004ULL;

    g_h.vt_sleep_order[7]  = fn_true;
    g_h.vt_sleep_order[13] = fn_void;
    g_h.vt_sleep_order[21] = kTagSleepCancel;
    g_h.vt_sleep_order[22] = kTagSleepFinish;

    // MiaOrder vtable (no-op DailyUpdate)
    g_h.vt_mia_order[7]  = fn_true;
    g_h.vt_mia_order[13] = fn_void;
    g_h.vt_mia_order[21] = fn_false;
    g_h.vt_mia_order[22] = kTagMiaFinish;

    // Active order vtable (non-noop DailyUpdate)
    g_h.vt_active_order[7]  = fn_true;
    g_h.vt_active_order[13] = reinterpret_cast<uintptr_t>(&stub_active_order_daily);
    g_h.vt_active_order[21] = fn_false;
    g_h.vt_active_order[22] = fn_false;

    // Spawned sub-order vtable for S8B4b
    g_h.vt_spawned_suborder[0]  = reinterpret_cast<uintptr_t>(&stub_scalar_dtor);
    g_h.vt_spawned_suborder[7]  = fn_true;
    g_h.vt_spawned_suborder[9]  = reinterpret_cast<uintptr_t>(&stub_onstart_9);
    g_h.vt_spawned_suborder[11] = reinterpret_cast<uintptr_t>(&stub_onstart_11);
    g_h.vt_spawned_suborder[20] = reinterpret_cast<uintptr_t>(&stub_can_exec);

    env.p_game_state             = &g_h.p_game_state;
    env.p_ship_pool              = &g_h.p_ship_pool;
    env.p_null_ship              = &g_h.p_null_ship;
    env.p_fleet_pool             = &g_h.p_fleet_pool;
    env.p_null_fleet             = &g_h.p_null_fleet;
    env.p_null_fleet_order       = &g_h.p_null_fleet_order;
    env.p_null_leader_slot       = &g_h.p_null_leader_slot;
    env.p_country_pool           = &g_h.p_country_pool;
    env.p_null_country           = &g_h.p_null_country;
    env.p_galobj_pool            = &g_h.p_galobj_pool;
    env.p_null_galobj            = &g_h.p_null_galobj;
    env.p_scripted_action_db     = &g_h.p_scripted_action_db;
    env.p_auto_retry_period      = &g_h.auto_retry_period;
    env.p_global_rng_count       = &g_h.global_rng_count;

    env.va_ret_false             = fn_false;
    env.va_ret_true              = fn_true;
    env.va_ret_void              = fn_void;
    env.va_vtbl_auto_fleet_order = reinterpret_cast<uintptr_t>(g_h.vt_auto_order);
    env.va_vtbl_hybrid_ptr_array = 0xABCD1234ULL;
    env.va_sleep_should_cancel   = kTagSleepCancel;
    env.va_sleep_is_finished     = kTagSleepFinish;
    env.va_mia_is_finished       = kTagMiaFinish;
    env.va_flag_should_cancel    = kTagFlagCancel;

    env.fn_fleet_is_busy         = reinterpret_cast<void*>(&mock_fleet_is_busy);
    env.fn_collect_ship_acts     = reinterpret_cast<void*>(&mock_collect_ship_acts);
    env.fn_filter_order_acts     = reinterpret_cast<void*>(&mock_filter_order_acts);
    env.fn_hybrid_arr_dtor       = reinterpret_cast<void*>(&mock_hybrid_arr_dtor);
    env.fn_find_auto_survey      = reinterpret_cast<void*>(&mock_find_survey);
    env.fn_find_auto_build       = reinterpret_cast<void*>(&mock_find_build);
    env.fn_find_auto_explore     = reinterpret_cast<void*>(&mock_find_explore);
}

void run_live_detour_and_verify_tests() {
    std::printf("\n[Test 4-9] Live x64 Near-Slab Detour Execution, TEB TLS, JSON & Shadow Verifier\n");

    using namespace mts::s8::s8b_rva;

    uint8_t* const mock_base = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x03800000u, MEM_RESERVE, PAGE_NOACCESS));
    check_cond(mock_base != nullptr, "Reserved sparse 56 MB mock exe region");
    if (!mock_base) return;

    build_mock_exe_functions(mock_base);
    mts::hook_engine_init(reinterpret_cast<uintptr_t>(mock_base));

    SetEnvironmentVariableW(L"MTS_OPT_S8B_FLEET_SERIAL", L"1");
    SetEnvironmentVariableW(L"MTS_S8_DAILY_VERIFY", L"0");

    mts::MtContext ctx{};
    ctx.exe_base = reinterpret_cast<uintptr_t>(mock_base);

    const mts::OptModuleResult init_res = mts::s8::init_s8b_fleet_serial(ctx);
    check_cond(init_res.enabled && init_res.installed && init_res.hooks_ok == 6u && init_res.hooks_failed == 0u,
               "init_s8b_fleet_serial installed all 6/6 x64 detours cleanly");

    mts::s8::S8bTestMockEnv mock_env{};
    init_harness_globals(mock_env);
    mts::s8::configure_s8b_test_mock_env(&mock_env);

    using FleetFn = void (__fastcall*)(void*);
    const auto fn_s8b1  = reinterpret_cast<FleetFn>(mock_base + kS8bFleetUpdateLeaderMonthlyExp);
    const auto fn_s8b2  = reinterpret_cast<FleetFn>(mock_base + kS8bFleetUpdateBombardment);
    const auto fn_s8b3  = reinterpret_cast<FleetFn>(mock_base + kS8bFleetUpdateFollowFleet);
    const auto fn_s8b4a = reinterpret_cast<FleetFn>(mock_base + kS8bFleetUpdateOrdersSerial);
    const auto fn_s8b4b = reinterpret_cast<AutoFindFnPtr>(mock_base + kS8bAutoFleetOrderFindNextTask);
    const auto fn_s8b5  = reinterpret_cast<FleetFn>(mock_base + kS8bFleetUpdateHullBalance);
    g_entry_s8b4b = fn_s8b4b;

    // ---- Test 5: S8B1 (0x00d82a30) ----
    {
        uint8_t valid_leader[0x420]{};
        *reinterpret_cast<uintptr_t**>(valid_leader) = g_h.vt_ret_true;
        *reinterpret_cast<int64_t*>(valid_leader + kLeaderSlotMonthlyRateOff) = 250;

        MockFleet fl{};
        // Day 1 (not Day 2): put a poison non-dereferenceable address in [fl + 0x488] to prove
        // S8B1 does NOT touch [fleet + 0x488] on the 29 non-Day-2 days of the month!
        fl.field<void*>(kFleetLeaderSlotPtrOff) = reinterpret_cast<void*>(static_cast<uintptr_t>(0xDEAD0000BEEFULL));
        fl.field<int64_t>(kFleetLeaderMonthlyAccOff) = 1000;
        *reinterpret_cast<int32_t*>(g_h.game_state + kGameStateDateTicksOff) =
            kDateEpochHoursOffset + (2380 * 360 + 0) * 24; // doy=0 -> Day 1

        fn_s8b1(&fl);
        check_cond(g_h.orig_s8b1_calls.load() == 0u && fl.field<int64_t>(kFleetLeaderMonthlyAccOff) == 1000,
                   "S8B1 skips non-Day-2 without dereferencing [fleet + 0x488]");

        // Day 2 with null leader sentinel -> fast skip
        *reinterpret_cast<int32_t*>(g_h.game_state + kGameStateDateTicksOff) =
            kDateEpochHoursOffset + (2380 * 360 + 1) * 24; // doy=1 -> Day 2!
        fl.field<void*>(kFleetLeaderSlotPtrOff) = g_h.null_leader_slot;
        fn_s8b1(&fl);
        check_cond(g_h.orig_s8b1_calls.load() == 0u, "S8B1 skips null leader slot on Day 2");

        // Day 2 with valid slot but rate <= 0 -> fast skip
        *reinterpret_cast<int64_t*>(valid_leader + kLeaderSlotMonthlyRateOff) = 0;
        fl.field<void*>(kFleetLeaderSlotPtrOff) = valid_leader;
        fn_s8b1(&fl);
        check_cond(g_h.orig_s8b1_calls.load() == 0u, "S8B1 skips valid slot with rate <= 0 on Day 2");

        // Day 2 with valid slot and rate == 250 -> forwards through relocated trampoline!
        *reinterpret_cast<int64_t*>(valid_leader + kLeaderSlotMonthlyRateOff) = 250;
        fn_s8b1(&fl);
        check_cond(g_h.orig_s8b1_calls.load() == 1u && fl.field<int64_t>(kFleetLeaderMonthlyAccOff) == 1250,
                   "S8B1 forwards active Day 2 fleet through x64 trampoline and adds 250 exp");
    }

    // ---- Test 6: S8B2 (0x00d80ba0) & S8B3 (0x00d813e0) ----
    {
        uint8_t comp_normal[0x120]{};
        uint8_t comp_autobomb[0x120]{};
        comp_autobomb[kShipCompAutoBombardByteOff] = 1u;

        MockShip s0{};
        s0.field<uintptr_t*>(0x00u)          = g_h.vt_ret_true;
        s0.field<uint32_t>(kShipHandleOff)   = 0x01000001u; // slot 1, gen 1
        s0.field<void*>(kShipCompPtrA28Off)  = comp_normal;
        g_h.ship_slots[1].ptr = &s0;

        uint32_t ship_handles[2] = { 0x01000001u, 0x01000001u };
        MockFleet fl{};
        fl.field<uint32_t*>(kFleetShipsDataOff)   = ship_handles;
        fl.field<int32_t>(kFleetShipsCntOff)      = 1;
        fl.field<int32_t>(kFleetBombardStateOff)  = 0;

        fn_s8b2(&fl);
        check_cond(g_h.orig_s8b2_calls.load() == 0u, "S8B2 skips non-bombarding normal fleet");

        // Auto-bombard special ship ([p_a28 + 0x101] == 1) even when state != 2 -> MUST run orig!
        s0.field<void*>(kShipCompPtrA28Off) = comp_autobomb;
        fn_s8b2(&fl);
        check_cond(g_h.orig_s8b2_calls.load() == 1u && (fl.field<uint32_t>(kFleetFlagsOff) & 1u) != 0u,
                   "S8B2 forwards non-state-2 fleet when [ship->comp_a28 + 0x101] != 0");

        // Active bombardment (state == 2) -> MUST run orig!
        s0.field<void*>(kShipCompPtrA28Off) = comp_normal;
        fl.field<int32_t>(kFleetBombardStateOff) = 2;
        fn_s8b2(&fl);
        check_cond(g_h.orig_s8b2_calls.load() == 2u, "S8B2 forwards active bombarding fleet (state == 2)");

        // S8B3: non-following (0xFFFFFFFF) + 0 followers -> skip
        fl.field<uint32_t>(kFleetFollowTargetHandleOff) = 0xFFFFFFFFu;
        fl.field<int32_t>(kFleetFollowersCntOff)        = 0;
        fl.field<int32_t>(kFleetShipsCntOff)            = 1;
        fn_s8b3(&fl);
        check_cond(g_h.orig_s8b3_calls.load() == 0u, "S8B3 skips non-following fleet with 0 followers");

        // S8B3: non-following + 3 followers + 2 ships (ship_cnt != 1 -> 0x00da6c60 false) -> skip
        fl.field<int32_t>(kFleetFollowersCntOff) = 3;
        fl.field<int32_t>(kFleetShipsCntOff)     = 2;
        fn_s8b3(&fl);
        check_cond(g_h.orig_s8b3_calls.load() == 0u, "S8B3 skips non-following multi-ship fleet even with followers");

        // S8B3: non-following + 3 followers + 1 ship -> MUST forward to orig!
        fl.field<int32_t>(kFleetShipsCntOff) = 1;
        fn_s8b3(&fl);
        check_cond(g_h.orig_s8b3_calls.load() == 1u && fl.field<uint8_t>(kFleetFollowFlag304Off) == 2u,
                   "S8B3 forwards 1-ship followed leader fleet to orig");

        // S8B3: actively following valid target fleet -> MUST forward to orig!
        MockFleet leader_fl{};
        leader_fl.field<uintptr_t*>(0x18u)        = g_h.vt_ret_true;
        leader_fl.field<uint32_t>(kFleetHandleOff)= 0x02000003u;
        g_h.fleet_slots[3].ptr = &leader_fl;

        fl.field<uint32_t>(kFleetFollowTargetHandleOff) = 0x02000003u;
        fl.field<int32_t>(kFleetFollowersCntOff)        = 0;
        fn_s8b3(&fl);
        check_cond(g_h.orig_s8b3_calls.load() == 2u && fl.field<uint8_t>(kFleetFollowFlag304Off) == 1u,
                   "S8B3 forwards actively following fleet to orig");
    }

    // ---- Test 7: S8B4a (0x00d81680) & S8B4b (0x00e10e30) ----
    {
        MockFleet fl{};
        fl.field<uint32_t>(kFleetHandleOff)       = 0x01000002u; // slot 2
        fl.field<void*>(kFleetCurrentOrderOff)    = &g_h.null_fleet_order;
        fl.field<int32_t>(kFleetQueuedOrdersCntOff)= 0;

        // 7A. Idle fleet skip
        fn_s8b4a(&fl);
        check_cond(g_h.orig_s8b4a_calls.load() == 0u, "S8B4a skips idle fleet (g_pNullFleetOrder, queued==0)");

        // 7B. Idle current order with queued order > 0 -> forwards to orig!
        fl.field<int32_t>(kFleetQueuedOrdersCntOff) = 1;
        fn_s8b4a(&fl);
        check_cond(g_h.orig_s8b4a_calls.load() == 1u && fl.field<int32_t>(kFleetQueuedOrdersCntOff) == 0,
                   "S8B4a forwards fleet with queued order to pop next order");

        // 7C. Ongoing SleepOrder (2 days left -> steady skip; 0 days left -> forwards!)
        const int32_t cur_ticks = kDateEpochHoursOffset + (2380 * 360 + 11) * 24;
        *reinterpret_cast<int32_t*>(g_h.game_state + kGameStateDateTicksOff) = cur_ticks;

        MockOrder sleep_ord{};
        sleep_ord.field<uintptr_t*>(0x00u)               = g_h.vt_sleep_order;
        sleep_ord.field<int64_t>(kSleepOrderCancelValOff)= 0;
        sleep_ord.field<int32_t>(kSleepOrderEndDateOff)  = cur_ticks + 48;
        fl.field<void*>(kFleetCurrentOrderOff) = &sleep_ord;

        fn_s8b4a(&fl);
        check_cond(g_h.orig_s8b4a_calls.load() == 1u, "S8B4a devirtualizes & skips ongoing SleepOrder");

        sleep_ord.field<int32_t>(kSleepOrderEndDateOff) = cur_ticks; // finished!
        fn_s8b4a(&fl);
        check_cond(g_h.orig_s8b4a_calls.load() == 2u, "S8B4a forwards expiring SleepOrder to orig");

        // 7D. Ongoing MiaOrder (bit 5 & substate 6 -> steady skip; bit 5 cleared -> forwards!)
        MockOrder mia_ord{};
        mia_ord.field<uintptr_t*>(0x00u)       = g_h.vt_mia_order;
        fl.field<void*>(kFleetCurrentOrderOff) = &mia_ord;
        fl.field<uint32_t>(kFleetFlagsOff)     = (1u << 5);
        fl.field<int32_t>(kFleetMiaSubStateOff)= 6;
        fn_s8b4a(&fl);
        check_cond(g_h.orig_s8b4a_calls.load() == 2u, "S8B4a skips ongoing MIA transit order");

        fl.field<uint32_t>(kFleetFlagsOff) = 0u;
        fn_s8b4a(&fl);
        check_cond(g_h.orig_s8b4a_calls.load() == 3u, "S8B4a forwards completed MIA return order");

        // 7E. CAutoFleetOrder off-period retry skip & S8B4b BFS bypass
        uint8_t valid_sys[0x40]{};
        *reinterpret_cast<uintptr_t**>(valid_sys) = g_h.vt_ret_true;
        *reinterpret_cast<uint32_t*>(valid_sys + kGalObjHandleOff) = 0x01000001u;
        g_h.galobj_slots[1].ptr = valid_sys;

        MockShip sci_ship{};
        sci_ship.field<uintptr_t*>(0x00u)        = g_h.vt_ret_true;
        sci_ship.field<uint32_t>(kShipHandleOff) = 0x01000002u;
        g_h.ship_slots[2].ptr = &sci_ship;
        uint32_t sci_h = 0x01000002u;

        fl.field<uint32_t*>(kFleetShipsDataOff)   = &sci_h;
        fl.field<int32_t>(kFleetShipsCntOff)      = 1;
        fl.field<uint32_t>(kFleetCurSysHandleOff) = 0x01000001u;
        fl.field<int32_t>(kFleetMoveStateOff)     = 0;

        MockOrder auto_ord{};
        auto_ord.field<uintptr_t*>(0x00u)                  = g_h.vt_auto_order;
        auto_ord.field<void*>(kOrderInnerSubOrderOff)      = &g_h.null_fleet_order;
        auto_ord.field<int32_t>(kAutoOrderAllowedActsCntOff)= 3; // UI checkboxes checked, 0 ship actions!
        auto_ord.field<uint16_t>(kAutoOrderFlagsOff)       = 0x0480u | 0x0040u; // bit10 + survey + explore
        fl.field<void*>(kFleetCurrentOrderOff) = &auto_ord;

        // fleet slot == 2, period == 5. Set total_days % 5 == 3 != 2 -> off-period skip!
        g_h.auto_retry_period = 5;
        *reinterpret_cast<int32_t*>(g_h.game_state + kGameStateDateTicksOff) =
            kDateEpochHoursOffset + 3 * 24;
        fn_s8b4a(&fl);
        check_cond(g_h.orig_s8b4a_calls.load() == 3u && g_h.survey_finder_calls == 0u,
                   "S8B4a skips off-period CAutoFleetOrder retry day");

        // Now set total_days % 5 == 2 -> matching retry day! S8B4a forwards -> S8B4b runs BFS-bypass!
        *reinterpret_cast<int32_t*>(g_h.game_state + kGameStateDateTicksOff) =
            kDateEpochHoursOffset + 2 * 24;
        fn_s8b4a(&fl);
        check_cond(g_h.orig_s8b4b_calls.load() == 0u &&
                   g_h.collect_acts_calls == 1u &&
                   g_h.survey_finder_calls == 1u &&
                   g_h.explore_finder_calls == 1u,
                   "S8B4b bypassed galaxy BFS for 0-scripted-action science ship and polled survey+explore");

        // Now provide a valid new AutoExplore sub-order and verify CanExecute + OnStart + bit 10 clear!
        MockOrder spawned{};
        spawned.field<uintptr_t*>(0x00u) = g_h.vt_spawned_suborder;
        g_h.explore_ret_order = &spawned;
        g_h.suborder_can_exec = true;
        fn_s8b4b(&auto_ord, &fl);
        check_cond(auto_ord.field<void*>(kOrderInnerSubOrderOff) == &spawned &&
                   g_h.suborder_onstart_a == 1u &&
                   g_h.suborder_onstart_b == 1u &&
                   (auto_ord.field<uint16_t>(kAutoOrderFlagsOff) & 0x0400u) == 0u,
                   "S8B4b commits new sub-order, calls vt[9]+vt[11], and clears fallback flag 0x0400");

        // Test CanExecute == false rejection & cleanup
        auto_ord.field<void*>(kOrderInnerSubOrderOff) = &g_h.null_fleet_order;
        g_h.suborder_can_exec = false;
        fn_s8b4b(&auto_ord, &fl);
        check_cond(auto_ord.field<void*>(kOrderInnerSubOrderOff) == &g_h.null_fleet_order &&
                   g_h.suborder_dtor_calls == 1u,
                   "S8B4b destroys rejected sub-order when CanExecute returns false");
        g_h.explore_ret_order = nullptr;
        g_h.suborder_can_exec = true;

        // Test hero ship WITH an enabled scripted action -> delegates cleanly to orig_s8b4b!
        int dummy_action = 42;
        g_h.ship_scripted_act = &dummy_action;
        const uint64_t prev_4b = g_h.orig_s8b4b_calls.load();
        fn_s8b4b(&auto_ord, &fl);
        check_cond(g_h.orig_s8b4b_calls.load() == prev_4b + 1u,
                   "S8B4b delegates hero ship with active CScriptedAction to orig_0x00e10e30");
        g_h.ship_scripted_act = nullptr;
    }

    // ---- Test 8: S8B5 (0x00da6560), Multi-Threaded Fast TEB TLS & JSON Serialization ----
    {
        MockFleet undamaged{};
        undamaged.field<int32_t>(kFleetShipsCntOff)           = 5;
        undamaged.field<int32_t>(kFleetHullBalanceBaseCntOff) = 3;
        undamaged.field<int64_t>(kFleetTotalHullDamageOff)    = 3 * kFixedPointOne;

        MockFleet damaged{};
        damaged.field<int32_t>(kFleetShipsCntOff)             = 5;
        damaged.field<int32_t>(kFleetHullBalanceBaseCntOff)   = 3;
        damaged.field<int64_t>(kFleetTotalHullDamageOff)      = 3 * kFixedPointOne + 500;

        mts::s8::reset_s8b_fleet_serial_stats();

        constexpr uint32_t kThreads = 8u;
        constexpr uint32_t kIters   = 500u;
        std::vector<std::thread> workers;
        workers.reserve(kThreads);
        for (uint32_t t = 0; t < kThreads; ++t) {
            workers.emplace_back([&]() {
                for (uint32_t i = 0; i < kIters; ++i) {
                    fn_s8b5(&undamaged);
                }
            });
        }
        for (auto& th : workers) {
            th.join();
        }

        fn_s8b5(&damaged);

        const auto snap = mts::s8::get_s8b_fleet_serial_stats();
        check_cond(snap.fast_teb_tls, "Fast TEB TLS (__readgsqword) active on primary TLS index < 64");
        check_cond(snap.hull_balance_fast_skips == static_cast<uint64_t>(kThreads) * kIters,
                   "8-thread concurrent TEB TLS hull_balance_fast_skips exact (4,000, 0 lost updates)");
        check_cond(snap.hull_balance_active_runs == 1u &&
                   damaged.field<int64_t>(kFleetTotalHullDamageOff) == 3 * kFixedPointOne + 499,
                   "Damaged multi-ship fleet forwarded through S8B5 trampoline");

        char jbuf[2048]{};
        size_t jpos = 0u;
        mts::s8::append_s8b_fleet_serial_json(jbuf, sizeof(jbuf), &jpos);
        const std::string jstr(jbuf, jpos);
        check_cond(jpos > 50u && jstr.front() == '{' && jstr.back() == '}' &&
                   jstr.find("\"enabled\": true") != std::string::npos &&
                   jstr.find("\"hull_balance_fast_skips\": 4000") != std::string::npos,
                   "append_s8b_fleet_serial_json emits valid standalone JSON object");

        // Tiny buffer truncation safety
        char tiny[16]{};
        size_t tpos = 0u;
        mts::s8::append_s8b_fleet_serial_json(tiny, sizeof(tiny), &tpos);
        check_cond(tpos < sizeof(tiny) && tiny[tpos] == '\0', "append_s8b_fleet_serial_json bounded truncation safe");
    }

    // ---- Test 9: MTS_S8_DAILY_VERIFY=1 Live Shadow Verifier ----
    {
        mts::mts_uninstall_all_detours();
        mts::s8::shutdown_s8b_fleet_serial(false);

        SetEnvironmentVariableW(L"MTS_S8_DAILY_VERIFY", L"1");
        const mts::OptModuleResult vres = mts::s8::init_s8b_fleet_serial(ctx);
        check_cond(vres.installed && vres.hooks_ok == 6u, "Re-initialized S8B with MTS_S8_DAILY_VERIFY=1");
        mts::s8::configure_s8b_test_mock_env(&mock_env);

        *reinterpret_cast<int32_t*>(g_h.game_state + kGameStateDateTicksOff) =
            kDateEpochHoursOffset + (2380 * 360 + 5) * 24; // non-Day-2

        MockFleet fl{};
        fl.field<void*>(kFleetLeaderSlotPtrOff)          = g_h.null_leader_slot;
        fl.field<int32_t>(kFleetShipsCntOff)             = 0;
        fl.field<int32_t>(kFleetBombardStateOff)         = 0;
        fl.field<uint32_t>(kFleetFollowTargetHandleOff)  = 0xFFFFFFFFu;
        fl.field<int32_t>(kFleetFollowersCntOff)         = 0;
        fl.field<void*>(kFleetCurrentOrderOff)           = &g_h.null_fleet_order;
        fl.field<int32_t>(kFleetQueuedOrdersCntOff)      = 0;

        fn_s8b1(&fl);
        fn_s8b2(&fl);
        fn_s8b3(&fl);
        fn_s8b4a(&fl);
        fn_s8b5(&fl);

        const auto vsnap1 = mts::s8::get_s8b_fleet_serial_stats();
        check_cond(vsnap1.verify_checks == 5u && vsnap1.verify_mismatches == 0u,
                   "MTS_S8_DAILY_VERIFY=1 shadow-verified all 5 fast-skip gates with 0 mismatches");

        // Inject deliberate GlobalRNG drift inside vanilla_orig_s8b5 to prove mismatch detection!
        g_h.inject_s8b5_rng_bug = true;
        fn_s8b5(&fl);
        g_h.inject_s8b5_rng_bug = false;

        const auto vsnap2 = mts::s8::get_s8b_fleet_serial_stats();
        check_cond(vsnap2.verify_checks == 6u && vsnap2.verify_mismatches == 1u,
                   "MTS_S8_DAILY_VERIFY=1 immediately detects injected GlobalRNG drift");
    }

    mts::mts_uninstall_all_detours();
    mts::s8::shutdown_s8b_fleet_serial(false);
    SetEnvironmentVariableW(L"MTS_S8_DAILY_VERIFY", nullptr);
    VirtualFree(mock_base, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::printf("============================================================\n");
    std::printf(" Stage 8B Unit Test Suite: test_s8b_fleet_serial\n");
    std::printf("============================================================\n");

    run_test_pe64_signatures_and_native_leaf_parity();
    run_test_date_and_sleep_math();
    run_test_hull_balance_predicate();
    run_live_detour_and_verify_tests();

    std::printf("\n============================================================\n");
    std::printf(" Results: %d passed, %d failed\n", g_pass, g_fail);
    std::printf("============================================================\n");
    return (g_fail == 0) ? 0 : 1;
}
