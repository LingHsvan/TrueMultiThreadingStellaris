#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "config.h"
#include "hook.h"
#include "mt_module.h"
#include "opt_s9c_ship_dmgmath.h"

#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <random>
#include <string>
#include <thread>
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
        std::printf("  [FAIL] %s\n", msg);
    }
}

void set_env_w(const wchar_t* name, const wchar_t* val) {
    SetEnvironmentVariableW(name, val);
}

// ============================================================================
// Pure C++ Reference Implementations (used on CI when stellaris.exe is absent,
// and cross-checked 100% against real stellaris.exe machine code when present)
// ============================================================================

int64_t ref_clausewitz_fixed_mul(int64_t a, int64_t b) noexcept {
    constexpr uint64_t kOff  = 0xb504f333ULL;
    constexpr uint64_t kSpan = 0x16a09e666ULL;
    if ((static_cast<uint64_t>(a) + kOff) <= kSpan &&
        (static_cast<uint64_t>(b) + kOff) <= kSpan) {
        return (a * b) / 100000LL;
    }
    const int64_t hi   = (a >= b) ? a : b;
    const int64_t lo   = (a >= b) ? b : a;
    const int64_t q    = hi / 100000LL;
    const int64_t r    = hi - q * 100000LL;
    const int64_t r_lo = static_cast<int64_t>(static_cast<uint64_t>(r) * static_cast<uint64_t>(lo));
    const int64_t q_lo = static_cast<int64_t>(static_cast<uint64_t>(q) * static_cast<uint64_t>(lo));
    return static_cast<int64_t>(static_cast<uint64_t>(r_lo / 100000LL) + static_cast<uint64_t>(q_lo));
}

int64_t ref_clausewitz_fixed_div(int64_t num, int64_t den) noexcept {
    if (den == 0) {
        return static_cast<int64_t>(0x00000000FFFFFFFFULL);
    }
    constexpr uint64_t kDivOff  = 0x53e2d6238da3ULL;
    constexpr uint64_t kDivSpan = 0xa7c5ac471b46ULL;
    if ((static_cast<uint64_t>(num) + kDivOff) <= kDivSpan) {
        return (num * 100000LL) / den;
    }
    const int64_t abs_den = (den < 0) ? -den : den;
    if (abs_den >= 0x2540be400LL) {
        return num / (den / 100000LL);
    }
    const int64_t n_hi = (num / 100000LL) * 100000LL;
    const int64_t n_lo = num - n_hi;
    const int64_t q1   = n_hi / den;
    const int64_t r1   = n_hi % den;
    return (n_lo * 100000LL) / den + (r1 * 100000LL) / den + q1 * 100000LL;
}

// ============================================================================
// PE64 Helper for Local Stellaris v4.6.2 (9281, TimeDateStamp=0x6b12a621)
// ============================================================================

bool is_v462_stellaris_pe(const char* exe_path) {
    if (!exe_path || !exe_path[0]) return false;
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    return f && nt.Signature == IMAGE_NT_SIGNATURE && nt.FileHeader.TimeDateStamp == 0x6b12a621u;
}

const char* resolve_v462_stellaris_exe() {
    static char env_buf[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableA("STELLARIS_V462_EXE", env_buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH && is_v462_stellaris_pe(env_buf)) {
        return env_buf;
    }
    constexpr const char* kCandidates[] = {
        "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
        "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    for (const char* c : kCandidates) {
        if (is_v462_stellaris_pe(c)) return c;
    }
    return nullptr;
}

bool read_pe_rva_bytes(const char* exe_path, uint32_t rva, uint8_t* out, size_t len) {
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;

    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;

    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (!f || nt.Signature != IMAGE_NT_SIGNATURE) return false;

    std::vector<IMAGE_SECTION_HEADER> secs(nt.FileHeader.NumberOfSections);
    f.read(reinterpret_cast<char*>(secs.data()),
           static_cast<std::streamsize>(secs.size() * sizeof(IMAGE_SECTION_HEADER)));
    if (!f) return false;

    for (const auto& s : secs) {
        const uint32_t va = s.VirtualAddress;
        const uint32_t sz = (s.Misc.VirtualSize > s.SizeOfRawData) ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (rva >= va && rva + len <= va + sz) {
            if (rva - va + len > s.SizeOfRawData) return false;
            const uint32_t file_off = s.PointerToRawData + (rva - va);
            f.seekg(file_off, std::ios::beg);
            f.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len));
            return static_cast<bool>(f);
        }
    }
    return false;
}

bool verify_pe_root_pdata_entry(const char* exe_path, uint32_t target_rva) {
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    const auto& pdir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!pdir.VirtualAddress || !pdir.Size) return false;

    std::vector<uint8_t> praw(pdir.Size);
    if (!read_pe_rva_bytes(exe_path, pdir.VirtualAddress, praw.data(), praw.size())) return false;

    for (size_t off = 0; off + 12 <= praw.size(); off += 12) {
        uint32_t b = 0, e = 0, u = 0;
        std::memcpy(&b, praw.data() + off, 4);
        std::memcpy(&e, praw.data() + off + 4, 4);
        std::memcpy(&u, praw.data() + off + 8, 4);
        if (b == target_rva && e > b) {
            uint8_t uw_hdr[4] = {};
            if (!read_pe_rva_bytes(exe_path, u, uw_hdr, sizeof(uw_hdr))) return false;
            const uint8_t flags = static_cast<uint8_t>(uw_hdr[0] >> 3);
            // Must NOT be a mid-function UNW_FLAG_CHAININFO (0x4) chunk!
            return ((flags & 0x4u) == 0u);
        }
    }
    return false;
}

bool commit_rva_range(uint8_t* base, uint32_t rva, size_t len, DWORD prot) {
    const uintptr_t start_page = (reinterpret_cast<uintptr_t>(base) + rva) & ~static_cast<uintptr_t>(0xFFFu);
    const uintptr_t end_page   = (reinterpret_cast<uintptr_t>(base) + rva + len + 0xFFFu) & ~static_cast<uintptr_t>(0xFFFu);
    return VirtualAlloc(reinterpret_cast<void*>(start_page), end_page - start_page, MEM_COMMIT, prot) != nullptr;
}

bool map_pe_slice_at_rva(const char* exe, uint8_t* base, uint32_t rva, size_t len) {
    if (!commit_rva_range(base, rva, len, PAGE_EXECUTE_READWRITE)) {
        return false;
    }
    if (!read_pe_rva_bytes(exe, rva, base + rva, len)) {
        return false;
    }
    FlushInstructionCache(GetCurrentProcess(), base + rva, len);
    return true;
}

// ============================================================================
// [Test 1] Verify Table, Forbidden RVA Non-Overlap, Env Contract & PE Prologues
// ============================================================================
void test_verify_table_and_contract() {
    std::printf("[Test 1] Verify table, boundary isolation, env toggles & PE root .pdata audit...\n");

    const mts::s9::S9cShipDmgMathVerifyEntry* table = nullptr;
    const size_t count = mts::s9::get_s9c_ship_dmgmath_verify_table(&table);
    check(count == 9u && table != nullptr, "Verify table exposes all 9 Stage 9C detour entries");

    // Forbidden sibling S9A & S9B RVAs from coordinator brief
    constexpr uint32_t kForbiddenS9AB[] = {
        0x00bb8dd0u, 0x00bb920au, 0x00bb95c0u, 0x00bb8900u,
        0x00bba0c0u, 0x00bba7ebu, 0x00bbeb50u, 0x00bb60b0u,
        0x00e95320u, 0x00bb7720u, 0x00bb7bd0u,
    };

    bool unique_and_isolated = true;
    for (size_t i = 0; i < count; ++i) {
        if (table[i].len != 12u || table[i].expected_bytes == nullptr || table[i].is_code_patch) {
            unique_and_isolated = false;
        }
        for (size_t j = i + 1; j < count; ++j) {
            if (table[i].rva == table[j].rva) unique_and_isolated = false;
        }
        for (uint32_t f : kForbiddenS9AB) {
            if (table[i].rva == f) unique_and_isolated = false;
        }
    }
    check(unique_and_isolated, "All 9 S9C RVAs have 12-byte sigs and 0 overlap with S9A/S9B RVAs");

    // Verify limit parser
    check(mts::s9::parse_s9c_verify_limit(nullptr) == 0u, "parse_s9c_verify_limit(nullptr) == 0");
    check(mts::s9::parse_s9c_verify_limit(L"0") == 0u, "parse_s9c_verify_limit('0') == 0");
    check(mts::s9::parse_s9c_verify_limit(L"off") == 0u, "parse_s9c_verify_limit('off') == 0");
    check(mts::s9::parse_s9c_verify_limit(L"1") == mts::s9::s9c_rva::kS9cDefaultVerifyBudget,
          "parse_s9c_verify_limit('1') == 262144 default live budget");
    check(mts::s9::parse_s9c_verify_limit(L"all") == UINT64_MAX, "parse_s9c_verify_limit('all') == UINT64_MAX");
    check(mts::s9::parse_s9c_verify_limit(L"  42 ") == 42u, "parse_s9c_verify_limit('42') == 42");

    // Disabled contract when MTS_OPT_S9C_SHIP_DMGMATH=0
    set_env_w(L"MTS_OPT_S9C_SHIP_DMGMATH", L"0");
    mts::MtContext ctx{};
    mts::OptModuleResult dis_res = mts::s9::init_s9c_ship_dmgmath(ctx);
    check(!dis_res.enabled && !dis_res.installed && dis_res.hooks_ok == 0u && dis_res.hooks_failed == 0u,
          "MTS_OPT_S9C_SHIP_DMGMATH=0 returns disabled with 0 hooks");

    char jbuf[512] = {};
    size_t jpos = 0;
    mts::s9::append_s9c_ship_dmgmath_json(jbuf, sizeof(jbuf), &jpos);
    check(std::strcmp(jbuf, "{\"enabled\": false}") == 0, "Disabled JSON matches {\"enabled\": false}");
    set_env_w(L"MTS_OPT_S9C_SHIP_DMGMATH", nullptr);

    // PE prologue & root .pdata check when v4.6.2 stellaris.exe is present
    const char* exe = resolve_v462_stellaris_exe();
    if (exe) {
        int sig_mm = 0;
        int pdata_mm = 0;
        for (size_t i = 0; i < count; ++i) {
            uint8_t actual[12] = {};
            if (!read_pe_rva_bytes(exe, table[i].rva, actual, 12u) ||
                std::memcmp(actual, table[i].expected_bytes, 12u) != 0) {
                ++sig_mm;
                std::printf("  [FAIL] 12B sig mismatch on %s @ 0x%08x\n", table[i].name, table[i].rva);
            }
            if (!verify_pe_root_pdata_entry(exe, table[i].rva)) {
                ++pdata_mm;
                std::printf("  [FAIL] Non-root .pdata on %s @ 0x%08x\n", table[i].name, table[i].rva);
            }
        }
        check(sig_mm == 0, "All 9 S9C 12-byte signatures match local v4.6.2 stellaris.exe");
        check(pdata_mm == 0, "All 9 S9C detour targets are root UNW_FLAG_CHAININFO==0 .pdata entries");
    } else {
        std::printf("  [SKIP] Local v4.6.2 stellaris.exe not found; skipping PE header signature audit\n");
    }
}

// ============================================================================
// [Test 2] _mul128 s9c_fixed_mul_exact vs REAL stellaris.exe CFixedPoint::operator*
//          (102,000+ adversarial, Titan-scale >0xb504f333 & random pairs)
// ============================================================================
void test_fixed_mul_vs_real_pe() {
    std::printf("[Test 2] _mul128 s9c_fixed_mul_exact vs REAL stellaris.exe 0x00dc4f70 (102,000+ pairs)...\n");

    using RealMulFn = int64_t (__fastcall*)(int64_t a, int64_t b);
    RealMulFn real_mul = &ref_clausewitz_fixed_mul;
    uint8_t* exec_mem = nullptr;

    const char* exe = resolve_v462_stellaris_exe();
    if (exe) {
        // Extract real 150-byte CFixedPoint::operator* kernel from 0x00dc4f70..0x00dc5006:
        //   Expects: rdx = a, r9 = b, r11 = 0xb504f333, r13 = 0x16a09e666; outputs rdx = result (clobbers r8, r9, r12).
        constexpr uint32_t kSliceRva = 0x00dc4f70u;
        constexpr size_t   kSliceLen = 0x00dc5006u - 0x00dc4f70u; // 150 bytes
        uint8_t slice[kSliceLen] = {};
        // Note: inside 0x00dc4f70..0x00dc5006, 0x00dc4f74 (5B: mov [rsp+0x20], r15) and
        // 0x00dc4f79 (3B: mov r15, r8) are interleaved prologue instructions from 0x00dc4f40!
        // NOP out those 8 interleaved register-save bytes (+4..+11) so our wrapper never touches r15/[rsp+0x20]!
        const bool ok = read_pe_rva_bytes(exe, kSliceRva, slice, kSliceLen);
        check(ok && slice[4] == 0x4Cu && slice[9] == 0x4Du,
              "Loaded real stellaris.exe 0x00dc4f70..0x00dc5006 CFixedPoint::operator* machine code");
        if (ok) {
            for (size_t k = 4; k < 12; ++k) slice[k] = 0x90u; // NOP interleaved r15 saves
            exec_mem = static_cast<uint8_t*>(
                VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
            if (exec_mem) {
                size_t p = 0;
                // push r12; push r13
                exec_mem[p++] = 0x41u; exec_mem[p++] = 0x54u;
                exec_mem[p++] = 0x41u; exec_mem[p++] = 0x55u;
                // mov r9, rdx (b -> r9); mov rdx, rcx (a -> rdx)
                exec_mem[p++] = 0x4Cu; exec_mem[p++] = 0x8Bu; exec_mem[p++] = 0xCAu;
                exec_mem[p++] = 0x48u; exec_mem[p++] = 0x8Bu; exec_mem[p++] = 0xD1u;
                // mov r11d, 0xb504f333
                exec_mem[p++] = 0x41u; exec_mem[p++] = 0xBBu;
                exec_mem[p++] = 0x33u; exec_mem[p++] = 0xF3u; exec_mem[p++] = 0x04u; exec_mem[p++] = 0xB5u;
                // movabs r13, 0x16a09e666
                exec_mem[p++] = 0x49u; exec_mem[p++] = 0xBDu;
                const uint64_t span = 0x16a09e666ULL;
                std::memcpy(exec_mem + p, &span, 8); p += 8;
                // Real 150B Clausewitz multiply kernel
                std::memcpy(exec_mem + p, slice, kSliceLen); p += kSliceLen;
                // mov rax, rdx; pop r13; pop r12; ret
                exec_mem[p++] = 0x48u; exec_mem[p++] = 0x8Bu; exec_mem[p++] = 0xC2u;
                exec_mem[p++] = 0x41u; exec_mem[p++] = 0x5Du;
                exec_mem[p++] = 0x41u; exec_mem[p++] = 0x5Cu;
                exec_mem[p++] = 0xC3u;
                FlushInstructionCache(GetCurrentProcess(), exec_mem, p);
                real_mul = reinterpret_cast<RealMulFn>(exec_mem);
            }
        }
    }

    const int64_t edges[] = {
        0LL, 1LL, -1LL, 2LL, -2LL, 49999LL, -49999LL, 50000LL, -50000LL,
        99999LL, -99999LL, 100000LL, -100000LL, 100001LL, -100001LL,
        250000LL, -250000LL,
        0xb504f332LL, -0xb504f332LL,
        0xb504f333LL, -0xb504f333LL,
        0xb504f334LL, -0xb504f334LL,
        0xb504f335LL, -0xb504f335LL,
        5000000000LL, -5000000000LL,         // 50,000.0 Titan hull/damage (> 0xb504f333!)
        25000000000LL, -25000000000LL,       // 250,000.0 StarbaseCitadel hull!
        750000000000LL, -750000000000LL,     // 7,500,000.0 Crisis Behemoth / Systemcraft!
        92233720368547LL, -92233720368547LL, // +-0x53e2d6238da3 (INT64_MAX / 100000)
        92233720368548LL, -92233720368548LL,
        1000000000000000LL, -1000000000000000LL,
        LLONG_MAX, LLONG_MAX - 1LL, LLONG_MIN + 1LL, LLONG_MIN,
    };

    int edge_mm = 0;
    constexpr size_t kNumEdges = sizeof(edges) / sizeof(edges[0]);
    for (size_t i = 0; i < kNumEdges; ++i) {
        for (size_t j = 0; j < kNumEdges; ++j) {
            const int64_t got = mts::s9::s9c_fixed_mul_exact(edges[i], edges[j]);
            const int64_t exp = real_mul(edges[i], edges[j]);
            if (got != exp) {
                if (edge_mm < 5) {
                    std::printf("  [MM] a=%lld b=%lld got=%lld exp=%lld\n",
                                static_cast<long long>(edges[i]),
                                static_cast<long long>(edges[j]),
                                static_cast<long long>(got),
                                static_cast<long long>(exp));
                }
                ++edge_mm;
            }
        }
    }
    check(edge_mm == 0, "0 / 1,849 boundary mismatches on s9c_fixed_mul_exact (incl. INT64_MIN/MAX & +-0xb504f333)");

    std::mt19937_64 rng(0x59C0DE123456789BULL);
    int rand_mm = 0;
    for (int i = 0; i < 100000; ++i) {
        int64_t a = 0, b = 0;
        switch (i & 7) {
            case 0: // Corvette/Destroyer range (within +-0xb504f333)
                a = static_cast<int64_t>(rng() % 6000000000ULL) - 3000000000LL;
                b = static_cast<int64_t>(rng() % 1000000ULL) - 200000LL;
                break;
            case 1: // Titan / Battleship / Starbase (> 0xb504f333 -> hits vanilla slow branch, _mul128 fast branch!)
                a = static_cast<int64_t>(3037000500ULL + (rng() % 500000000000ULL));
                b = static_cast<int64_t>(rng() % 2000000ULL) - 500000LL;
                break;
            case 2: // Both > 0xb504f333 (large squared distances / massive modded damage * mult)
                a = static_cast<int64_t>(3037000500ULL + (rng() % 100000000000ULL));
                b = static_cast<int64_t>(3037000500ULL + (rng() % 100000000000ULL));
                if (rng() & 1ULL) a = -a;
                if (rng() & 2ULL) b = -b;
                break;
            case 3: // Near +-0xb504f333 threshold window
                a = ((rng() & 1ULL) ? 0xb504f333LL : -0xb504f333LL) + static_cast<int64_t>(rng() % 2049ULL) - 1024LL;
                b = ((rng() & 2ULL) ? 0xb504f333LL : -0xb504f333LL) + static_cast<int64_t>(rng() % 2049ULL) - 1024LL;
                break;
            case 4: // Huge 128-bit product (> INT64_MAX -> tests hi128 != lo128>>63 fallback)
                a = static_cast<int64_t>(rng() >> 16) - (1LL << 46);
                b = static_cast<int64_t>(rng() >> 16) - (1LL << 46);
                break;
            default: // Full arbitrary 64-bit signed integers!
                a = static_cast<int64_t>(rng());
                b = static_cast<int64_t>(rng());
                break;
        }
        const int64_t got = mts::s9::s9c_fixed_mul_exact(a, b);
        const int64_t exp = real_mul(a, b);
        if (got != exp) {
            if (rand_mm < 5) {
                std::printf("  [MM-RAND] a=%lld b=%lld got=%lld exp=%lld\n",
                            static_cast<long long>(a), static_cast<long long>(b),
                            static_cast<long long>(got), static_cast<long long>(exp));
            }
            ++rand_mm;
        }
    }
    check(rand_mm == 0, "0 / 100,000 random & Titan-scale mismatches on s9c_fixed_mul_exact");

    if (exec_mem) {
        VirtualFree(exec_mem, 0, MEM_RELEASE);
    }
}

// ============================================================================
// [Test 3] PIC Kernels: 0x00730500 (AvgDmg), 0x00b26340 (RollDmg),
//          0x003aa8f0 (Vec2LenSq) & 0x00e4be70 (Robin-Hood Section Mod Map)
//          (80,000+ real PE PIC cross-checks)
// ============================================================================
void test_pic_kernels_vs_real_pe() {
    std::printf("[Test 3] 0x00730500, 0x00b26340, 0x003aa8f0 & 0x00e4be70 vs REAL PE PIC (80,000+ inputs)...\n");

    uint8_t* rwx = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(rwx != nullptr, "VirtualAlloc RWX for PIC kernels");
    if (!rwx) return;

    const char* exe = resolve_v462_stellaris_exe();
    using RealAvgFn  = int64_t* (__fastcall*)(const int64_t* dmg_range, int64_t* out);
    using RealRollFn = int64_t* (__fastcall*)(const int64_t* dmg_range, int64_t* out, int32_t rnd);
    using RealLenFn  = int64_t* (__fastcall*)(const int64_t* vec2, int64_t* out);
    using RealMapFn  = int32_t  (__fastcall*)(const void* sec_tmpl, uint32_t base_id);

    RealAvgFn  real_avg  = nullptr;
    RealRollFn real_roll = nullptr;
    RealLenFn  real_len  = nullptr;
    RealMapFn  real_map  = nullptr;

    if (exe) {
        if (read_pe_rva_bytes(exe, 0x00730500u, rwx + 0x0000, 0xFDu)) {
            real_avg = reinterpret_cast<RealAvgFn>(rwx + 0x0000);
        }
        if (read_pe_rva_bytes(exe, 0x00b26340u, rwx + 0x0400, 0x1E4u)) {
            real_roll = reinterpret_cast<RealRollFn>(rwx + 0x0400);
        }
        if (read_pe_rva_bytes(exe, 0x003aa8f0u, rwx + 0x0800, 0x122u)) {
            real_len = reinterpret_cast<RealLenFn>(rwx + 0x0800);
        }
        if (read_pe_rva_bytes(exe, 0x00e4be70u, rwx + 0x0C00, 0xD2u)) {
            real_map = reinterpret_cast<RealMapFn>(rwx + 0x0C00);
        }
        FlushInstructionCache(GetCurrentProcess(), rwx, 0x1000);
        check(real_avg && real_roll && real_len && real_map,
              "Loaded all 4 100%-PIC kernels directly from local v4.6.2 stellaris.exe");
    }

    std::mt19937_64 rng(0x9C33445566778899ULL);

    // 3A: 25,000 Average Damage checks (including > 0x53e2d6238da3 & INT64_MIN/MAX)
    int avg_mm = 0;
    const int64_t avg_edges[] = {
        0LL, 1LL, -1LL, 2LL, -2LL, 3LL, -3LL, 99999LL, -99999LL, 100001LL, -100001LL,
        0x53e2d6238da2LL, 0x53e2d6238da3LL, 0x53e2d6238da4LL, 0x53e2d6238da5LL,
        -0x53e2d6238da2LL, -0x53e2d6238da3LL, -0x53e2d6238da4LL, -0x53e2d6238da5LL,
        100000000000100001LL, -100000000000100001LL, LLONG_MAX, LLONG_MIN,
    };
    for (int i = 0; i < 25000; ++i) {
        int64_t dr[2];
        if (i < static_cast<int>(sizeof(avg_edges) / sizeof(avg_edges[0]))) {
            dr[0] = avg_edges[(i * 3) % (sizeof(avg_edges) / sizeof(avg_edges[0]))];
            dr[1] = avg_edges[i];
        } else {
            dr[0] = static_cast<int64_t>(rng());
            dr[1] = (i & 1) ? static_cast<int64_t>(rng()) : (static_cast<int64_t>(rng() % 50000000000ULL) - 1000000000LL);
        }
        const int64_t got = mts::s9::s9c_weapon_avg_dmg_exact(dr[0], dr[1]);
        int64_t exp = 0;
        if (real_avg) {
            real_avg(dr, &exp);
        } else {
            exp = static_cast<int64_t>(static_cast<uint64_t>(dr[0]) +
                                       static_cast<uint64_t>(ref_clausewitz_fixed_div(dr[1], 200000LL)));
        }
        if (got != exp) ++avg_mm;
    }
    check(avg_mm == 0, "0 / 25,000 mismatches on s9c_weapon_avg_dmg_exact (0x00730500)");

    // 3B: 25,000 Random Weapon Damage Roll checks
    int roll_mm = 0;
    const int32_t rnd_edges[] = { 0, 1, -1, 500, -500, 999, -999, 1000, -1000, 1001, -1001, INT32_MAX, INT32_MIN };
    for (int i = 0; i < 25000; ++i) {
        int64_t dr[2];
        int32_t rv = 0;
        if (i < 13) {
            dr[0] = 1000000LL * i;
            dr[1] = 5000000000LL; // Titan > 0xb504f333 spread!
            rv    = rnd_edges[i];
        } else {
            dr[0] = static_cast<int64_t>(rng() % 100000000000ULL) - 1000000000LL;
            dr[1] = (i % 7 == 0) ? 0LL : ((i & 1)
                ? static_cast<int64_t>(rng() % 50000000000ULL)
                : static_cast<int64_t>(rng()));
            rv    = static_cast<int32_t>(rng());
        }
        const int64_t got = mts::s9::s9c_weapon_roll_dmg_exact(dr[0], dr[1], rv);
        int64_t exp = 0;
        if (real_roll) {
            real_roll(dr, &exp, rv);
        } else {
            if (dr[1] == 0) {
                exp = dr[0];
            } else {
                const uint32_t sm = static_cast<uint32_t>(rv >> 31);
                const int32_t aw  = static_cast<int32_t>((static_cast<uint32_t>(rv) ^ sm) - sm);
                const int64_t pct = ref_clausewitz_fixed_div(static_cast<int64_t>(aw % 1000) * 100000LL, 100000000LL);
                exp = static_cast<int64_t>(static_cast<uint64_t>(dr[0]) +
                                           static_cast<uint64_t>(ref_clausewitz_fixed_mul(pct, dr[1])));
            }
        }
        if (got != exp) ++roll_mm;
    }
    check(roll_mm == 0, "0 / 25,000 mismatches on s9c_weapon_roll_dmg_exact (0x00b26340)");

    // 3C: 15,000 SVector2Fixed::LengthSquared checks (0x003aa8f0)
    int len_mm = 0;
    for (int i = 0; i < 15000; ++i) {
        int64_t v[2];
        if (i & 1) {
            v[0] = static_cast<int64_t>(rng() % 20000000000ULL) - 10000000000LL; // > 0xb504f333!
            v[1] = static_cast<int64_t>(rng() % 20000000000ULL) - 10000000000LL;
        } else {
            v[0] = static_cast<int64_t>(rng());
            v[1] = static_cast<int64_t>(rng());
        }
        const int64_t got = mts::s9::s9c_vec2_len_sq_exact(v[0], v[1]);
        int64_t exp = 0;
        if (real_len) {
            real_len(v, &exp);
        } else {
            exp = static_cast<int64_t>(static_cast<uint64_t>(ref_clausewitz_fixed_mul(v[0], v[0])) +
                                       static_cast<uint64_t>(ref_clausewitz_fixed_mul(v[1], v[1])));
        }
        if (got != exp) ++len_mm;
    }
    check(len_mm == 0, "0 / 15,000 mismatches on s9c_vec2_len_sq_exact (0x003aa8f0)");

    // 3D: 15,000 Robin-Hood CShipSectionTemplate modifier ID probe checks (0x00e4be70)
    // Build a realistic 16-bucket Robin-Hood table (+max_psl=4 tail) with colliding keys
    constexpr int32_t kMask = 15;
    constexpr uint8_t kMaxPsl = 5;
    std::vector<uint8_t> buckets(static_cast<size_t>(kMask + 1 + kMaxPsl + 2) * 12u, 0u);
    auto insert_rh = [&](uint32_t key, int32_t val) {
        uint32_t cur_k = key;
        int32_t  cur_v = val;
        uint8_t  psl   = 1u;
        size_t   idx   = static_cast<size_t>(mts::s9::s9c_fnv1a_u32(key) & static_cast<uint32_t>(kMask));
        for (;;) {
            uint8_t* b = buckets.data() + idx * 12u;
            if (b[0] == 0u) {
                b[0] = psl;
                std::memcpy(b + 4, &cur_k, 4);
                std::memcpy(b + 8, &cur_v, 4);
                return;
            }
            if (psl > b[0]) {
                uint32_t tmp_k = 0;
                int32_t  tmp_v = 0;
                const uint8_t tmp_p = b[0];
                std::memcpy(&tmp_k, b + 4, 4);
                std::memcpy(&tmp_v, b + 8, 4);
                b[0] = psl;
                std::memcpy(b + 4, &cur_k, 4);
                std::memcpy(b + 8, &cur_v, 4);
                cur_k = tmp_k;
                cur_v = tmp_v;
                psl   = tmp_p;
            }
            ++idx;
            ++psl;
        }
    };
    insert_rh(0x2fu, 0x142);
    insert_rh(0x39u, 0x155);
    insert_rh(0x71u, 0x188);
    insert_rh(0x4au, 0x199);
    insert_rh(0x12fu, 0x201);
    insert_rh(0x22fu, 0x202);
    insert_rh(0x32fu, 0x203);
    insert_rh(0x42fu, 0x204);

    alignas(16) uint8_t sec_tmpl[0xAC0] = {};
    uint8_t* bptr = buckets.data();
    std::memcpy(sec_tmpl + 0xaa8, &bptr, sizeof(bptr));
    std::memcpy(sec_tmpl + 0xab4, &kMask, sizeof(kMask));
    sec_tmpl[0xab8] = kMaxPsl;

    int map_mm = 0;
    for (int i = 0; i < 15000; ++i) {
        const uint32_t qk = (i < 1024) ? static_cast<uint32_t>(i) : static_cast<uint32_t>(rng());
        const int32_t got = mts::s9::s9c_probe_section_mod_map(sec_tmpl, qk);
        if (real_map) {
            const int32_t exp = real_map(sec_tmpl, qk);
            if (got != exp) ++map_mm;
        } else {
            if (qk == 0x2fu && got != 0x142) ++map_mm;
            if (qk == 0x39u && got != 0x155) ++map_mm;
            if (qk == 0x71u && got != 0x188) ++map_mm;
            if (qk == 0x999u && got != 0x25f) ++map_mm;
        }
    }
    check(map_mm == 0, "0 / 15,000 mismatches on s9c_probe_section_mod_map (0x00e4be70)");

    VirtualFree(rwx, 0, MEM_RELEASE);
}

// ============================================================================
// [Test 4] Single-Pass AVX2 vs Scalar Multi-ID CModifierNode Batch Lookup
//          (30,000 randomized modifier arrays & duplicate-ID stress cases)
// ============================================================================
void test_avx2_multi_mod_lookup() {
    std::printf("[Test 4] Single-pass AVX2 vs Scalar multi-ID CModifierNode lookup (30,000 batches)...\n");

    std::mt19937 rng(0xABCD9911u);
    int mm = 0;

    for (int iter = 0; iter < 30000; ++iter) {
        const int32_t n = static_cast<int32_t>(iter % 160); // 0..159 (covers 0, <8, 8..159, unaligned tails)
        std::vector<int32_t> ids(static_cast<size_t>(n));
        for (int32_t i = 0; i < n; ++i) {
            // Frequent duplicate IDs in range 0..95 to verify strict lowest-index first-match parity!
            ids[static_cast<size_t>(i)] = static_cast<int32_t>(rng() % 96u);
        }

        const uint32_t qcnt = 1u + (static_cast<uint32_t>(iter) % 8u); // 1..8
        int32_t qids[8] = {};
        for (uint32_t k = 0; k < qcnt; ++k) {
            // Include duplicate query IDs and missing IDs (>= 96)
            qids[k] = static_cast<int32_t>(rng() % 128u);
        }

        int32_t idx_avx2[8]   = {};
        int32_t idx_scalar[8] = {};
        mts::s9::s9c_lookup_mods_batch_avx2(ids.empty() ? nullptr : ids.data(), n, qids, qcnt, idx_avx2);
        mts::s9::s9c_lookup_mods_batch_scalar(ids.empty() ? nullptr : ids.data(), n, qids, qcnt, idx_scalar);

        for (uint32_t k = 0; k < qcnt; ++k) {
            int32_t naive = -1;
            for (int32_t i = 0; i < n; ++i) {
                if (ids[static_cast<size_t>(i)] == qids[k]) {
                    naive = i;
                    break;
                }
            }
            if (idx_avx2[k] != naive || idx_scalar[k] != naive) {
                ++mm;
            }
        }
    }
    check(mm == 0, "0 / 30,000 batch mismatches between AVX2, Scalar, and first-match reference");
}

// ============================================================================
// [Test 5] Full Live Near-Slab Detour + MTS_S9_COMBAT_VERIFY=all Cross-Check
//          Against Unmodified REAL stellaris.exe Machine Code for ALL 9 Hooks!
//          (50,000+ single-thread & 8-thread concurrent combat invocations)
// ============================================================================

#pragma warning(push)
#pragma warning(disable: 4324)
struct MockCombatWorld {
    // Modifier database (512 modifier entries * 0xb0 bytes)
    std::vector<uint8_t> mod_db;
    const uint8_t*       mod_db_ptr = nullptr;

    // CShipSectionTemplate with Robin-Hood map at +0xaa8 & defense stat at +0x6a8
    std::vector<uint8_t> rh_buckets;
    alignas(16) uint8_t  sec_tmpl[0xAC0] = {};
    alignas(16) uint8_t  sec_entry[0x220] = {};
    alignas(16) uint8_t  ship_design[0x40] = {};

    // Ship CModifierNode (96 active modifiers: ids[] + 16B-strided values[])
    std::vector<int32_t> ship_mod_ids;
    std::vector<int64_t> ship_mod_vals2; // stride 16B = 2 x int64_t per modifier
    alignas(16) uint8_t  ship[0x1000] = {};
    alignas(16) uint8_t  null_ship[0x1000] = {};
    void*                null_ship_ptr = nullptr;

    // CEntityPool<CShip>
    alignas(16) uint8_t  pool_slots[16 * 8] = {};
    alignas(16) uint8_t  ship_pool[0x40] = {};
    const uint8_t*       ship_pool_ptr = nullptr;

    // CWeaponComponent + sub7f0 + parent60 + tmpl50 + tag entries (stride 0x48)
    alignas(16) uint8_t  comp_sub7f0[0x100] = {};
    alignas(16) uint8_t  comp_parent60[0x100] = {};
    alignas(16) uint8_t  comp_tmpl50[0x1200] = {};
    alignas(16) uint8_t  comp_tags[0x48 * 6] = {};
    alignas(16) uint8_t  weapon_comp[0x860] = {};

    // Vtables
    uintptr_t            vt_ship20[128] = {};
    uintptr_t            vt_ship40[128] = {};
    uintptr_t            vt_ship518[8]  = {};
    uintptr_t            vt_sub7f0[4]   = {};
};
#pragma warning(pop)

const uint8_t* __fastcall mock_ship518_get_design(void* sub518) {
    // sub518 + 8 stores pointer to ship_design
    return *reinterpret_cast<const uint8_t* const*>(static_cast<const uint8_t*>(sub518) + 8);
}

void* __fastcall mock_ship20_calc_evasion(void* sub20, void* out_evasion, void* /*arg2*/) {
    const int64_t base_ev = *reinterpret_cast<const int64_t*>(static_cast<const uint8_t*>(sub20) + 0x100);
    *reinterpret_cast<int64_t*>(out_evasion) = base_ev + 15000LL;
    return out_evasion;
}

void init_mock_combat_world(
    MockCombatWorld& w,
    uintptr_t        va_ret_true,
    uintptr_t        va_get_coord,
    uintptr_t        va_get_mod_node,
    uintptr_t        va_is_destroyed)
{
    w.mod_db.assign(512u * 0xb0u, 0u);
    for (int32_t id = 0; id < 512; ++id) {
        uint8_t* entry = w.mod_db.data() + static_cast<size_t>(id) * 0xb0u;
        const int64_t min_floor = (id % 3 == 0) ? 20000LL : -500000LL; // 0.20x or -5.0x min floor at +0xa0
        const uint32_t flags    = (id % 2 == 1) ? (1u << 5) : 0u;      // odd IDs clamp to [0, 100000] at +0xa8!
        std::memcpy(entry + 0xa0u, &min_floor, 8);
        std::memcpy(entry + 0xa8u, &flags, 4);
    }
    w.mod_db_ptr = w.mod_db.data();

    // Robin-Hood map on sec_tmpl
    constexpr int32_t kMask = 7;
    constexpr uint8_t kMaxPsl = 3;
    w.rh_buckets.assign(static_cast<size_t>(kMask + 1 + kMaxPsl + 2) * 12u, 0u);
    auto put_rh = [&](uint32_t key, int32_t val) {
        size_t idx = static_cast<size_t>(mts::s9::s9c_fnv1a_u32(key) & static_cast<uint32_t>(kMask));
        uint8_t psl = 1u;
        while (w.rh_buckets[idx * 12u] != 0u) { ++idx; ++psl; }
        w.rh_buckets[idx * 12u] = psl;
        std::memcpy(w.rh_buckets.data() + idx * 12u + 4u, &key, 4);
        std::memcpy(w.rh_buckets.data() + idx * 12u + 8u, &val, 4);
    };
    put_rh(0x2fu, 110);
    put_rh(0x39u, 111);
    put_rh(0x71u, 112);
    put_rh(0x4au, 113);

    uint8_t* rh_ptr = w.rh_buckets.data();
    std::memcpy(w.sec_tmpl + 0xaa8, &rh_ptr, 8);
    std::memcpy(w.sec_tmpl + 0xab4, &kMask, 4);
    w.sec_tmpl[0xab8] = kMaxPsl;
    const int64_t sec_armor_base = 4200000000LL; // 42,000.0 (> 0xb504f333!)
    std::memcpy(w.sec_tmpl + 0x6a8, &sec_armor_base, 8);

    uint8_t* sec_tmpl_ptr = w.sec_tmpl;
    std::memcpy(w.sec_entry + 0x08, &sec_tmpl_ptr, 8);
    std::memcpy(w.sec_entry + 0x110 + 0x08, &sec_tmpl_ptr, 8);
    uint8_t* sec_entry_ptr = w.sec_entry;
    const int32_t sec_cnt = 2;
    std::memcpy(w.ship_design + 0x20, &sec_entry_ptr, 8);
    std::memcpy(w.ship_design + 0x2c, &sec_cnt, 4);

    // 96 active modifiers on ship (at ship + 0xb88 = (ship + 0x40) + 0xb48!)
    w.ship_mod_ids.resize(96);
    w.ship_mod_vals2.resize(96 * 2, 0);
    for (int32_t i = 0; i < 96; ++i) {
        w.ship_mod_ids[static_cast<size_t>(i)] = 10 + i * 2; // even IDs 10..200
        w.ship_mod_vals2[static_cast<size_t>(i) * 2u] = (i % 5 == 0) ? -35000LL : (12500LL + i * 1000LL);
    }
    // Place targeted IDs across early, middle, AVX2-boundary, and tail lanes!
    w.ship_mod_ids[3]  = 0x2f;  w.ship_mod_vals2[3 * 2]  = 45000LL;   // odd -> clamped [0, 100000]
    w.ship_mod_ids[19] = 110;   w.ship_mod_vals2[19 * 2] = 180000LL;  // even -> unclamped 1.80x
    w.ship_mod_ids[31] = 0x39;  w.ship_mod_vals2[31 * 2] = 150000LL;  // odd -> clamped to 100000!
    w.ship_mod_ids[48] = 111;   w.ship_mod_vals2[48 * 2] = -25000LL;  // odd -> clamped to 0!
    w.ship_mod_ids[64] = 0x71;  w.ship_mod_vals2[64 * 2] = 85000LL;   // odd -> clamped 85000
    w.ship_mod_ids[79] = 112;   w.ship_mod_vals2[79 * 2] = 60000LL;
    w.ship_mod_ids[88] = 201;   w.ship_mod_vals2[88 * 2] = 120000LL;  // weapon tag 0 (odd -> clamped 100000)
    w.ship_mod_ids[91] = 202;   w.ship_mod_vals2[91 * 2] = 240000LL;  // weapon tag 1 (even -> 240000)
    w.ship_mod_ids[94] = 203;   w.ship_mod_vals2[94 * 2] = -40000LL;  // weapon tag 2 (odd -> clamped 0)
    w.ship_mod_ids[95] = 204;   w.ship_mod_vals2[95 * 2] = 55000LL;   // extra_mod_id in scalar tail!

    int32_t* mod_ids_ptr  = w.ship_mod_ids.data();
    int64_t* mod_vals_ptr = w.ship_mod_vals2.data();
    const int32_t mod_cnt = 96;
    uint8_t* mod_node = w.ship + 0xb88;
    std::memcpy(mod_node + 0x10, &mod_ids_ptr, 8);
    std::memcpy(mod_node + 0x1c, &mod_cnt, 4);
    std::memcpy(mod_node + 0x38, &mod_vals_ptr, 8);

    // Vtables for CShip (+0x20, +0x40, +0x518)
    w.vt_ship20[1]                      = va_get_coord;
    w.vt_ship20[0x68u / sizeof(void*)]  = reinterpret_cast<uintptr_t>(&mock_ship20_calc_evasion);
    w.vt_ship40[0x90u / sizeof(void*)]  = va_get_mod_node;
    w.vt_ship40[0x308u / sizeof(void*)] = va_is_destroyed;
    w.vt_ship518[2]                     = reinterpret_cast<uintptr_t>(&mock_ship518_get_design);
    w.vt_sub7f0[1]                      = va_ret_true;

    uintptr_t* p_vt20  = w.vt_ship20;
    uintptr_t* p_vt40  = w.vt_ship40;
    uintptr_t* p_vt518 = w.vt_ship518;
    uint8_t*   p_des   = w.ship_design;

    std::memcpy(w.ship + 0x20,  &p_vt20, 8);
    std::memcpy(w.ship + 0x40,  &p_vt40, 8);
    std::memcpy(w.ship + 0x518, &p_vt518, 8);
    std::memcpy(w.ship + 0x520, &p_des, 8);

    std::memcpy(w.null_ship + 0x20, &p_vt20, 8);
    std::memcpy(w.null_ship + 0x40, &p_vt40, 8);
    w.null_ship_ptr = w.null_ship;

    const uint32_t ship_handle = 0x00020003u; // gen=2, idx=3
    std::memcpy(w.ship + 0x18, &ship_handle, 4);
    const uint32_t ship_flags_510 = 0x10884u; // bit 3 == 0 (alive!)
    std::memcpy(w.ship + 0x510, &ship_flags_510, 4);
    w.ship[0x980] = 2u; // ship class index 2
    const int32_t sec_idx = 1;
    std::memcpy(w.ship + 0xa44, &sec_idx, 4);

    // Ship coordinates at ship + 0xaa8 (+0x08 = x, +0x10 = y)
    const int64_t ship_x = 12500000LL;
    const int64_t ship_y = -8400000LL;
    std::memcpy(w.ship + 0xaa8 + 0x08, &ship_x, 8);
    std::memcpy(w.ship + 0xaa8 + 0x10, &ship_y, 8);

    // Titan-scale hull/shields/armor (> 0xb504f333!)
    const int64_t cur_hull    = 6500000000LL;
    const int64_t cur_shields = 4800000000LL;
    const int64_t cur_armor   = 5200000000LL;
    const int64_t base_f20    = 35000LL;
    std::memcpy(w.ship + 0xb00, &cur_hull, 8);
    std::memcpy(w.ship + 0xb08, &cur_shields, 8);
    std::memcpy(w.ship + 0xb10, &cur_armor, 8);
    std::memcpy(w.ship + 0xf20, &base_f20, 8);

    // Ship pool slot 3 -> w.ship
    void* ship_ptr = w.ship;
    std::memcpy(w.pool_slots + 3u * 16u + 8u, &ship_ptr, 8);
    uint8_t* slots_ptr = w.pool_slots;
    const uint32_t pool_cap = 8u;
    std::memcpy(w.ship_pool + 0x18, &slots_ptr, 8);
    std::memcpy(w.ship_pool + 0x20, &pool_cap, 4);
    w.ship_pool_ptr = w.ship_pool;

    // Weapon component setup
    uintptr_t* p_vt7f0 = w.vt_sub7f0;
    std::memcpy(w.comp_sub7f0, &p_vt7f0, 8);
    w.comp_sub7f0[0xee] = 0u;
    w.comp_sub7f0[0xef] = 0u;

    std::memcpy(w.comp_parent60 + 0x80, &ship_handle, 4);
    const int64_t firing_arc = 0; // 360-deg turret by default
    std::memcpy(w.comp_tmpl50 + 0x11b8, &firing_arc, 8);

    // 4 weapon tag entries (stride 0x48): tag ID at +0x00, mod_id at +0x38
    const uint32_t tag_types[4]  = { 0x1001u, 0x2002u, mts::s9::s9c_rva::kS9cTag440b, 0x3003u };
    const int32_t  tag_modids[4] = { 201, 202, 203, 110 };
    for (int k = 0; k < 4; ++k) {
        std::memcpy(w.comp_tags + static_cast<size_t>(k) * 0x48u + 0x00u, &tag_types[k], 4);
        std::memcpy(w.comp_tags + static_cast<size_t>(k) * 0x48u + 0x38u, &tag_modids[k], 4);
    }

    uint8_t* p_tmpl50 = w.comp_tmpl50;
    uint8_t* p_par60  = w.comp_parent60;
    uint8_t* p_sub7f0 = w.comp_sub7f0;
    uint8_t* p_tags   = w.comp_tags;
    const int32_t tag_cnt = 4;

    std::memcpy(w.weapon_comp + 0x50,  &p_tmpl50, 8);
    std::memcpy(w.weapon_comp + 0x60,  &p_par60,  8);
    w.weapon_comp[0xc0] = 0u;
    std::memcpy(w.weapon_comp + 0x7f0, &p_sub7f0, 8);
    std::memcpy(w.weapon_comp + 0x838, &p_tags,   8);
    std::memcpy(w.weapon_comp + 0x844, &tag_cnt,  4);
}

void test_live_pe_detours_and_shadow_verify() {
    std::printf("[Test 5] Live 9-hook detour installation + MTS_S9_COMBAT_VERIFY=all vs REAL stellaris.exe (50,000+ calls)...\n");

    const char* exe = resolve_v462_stellaris_exe();
    if (!exe) {
        std::printf("  [SKIP] Local v4.6.2 stellaris.exe not found; running synthetic mock test instead\n");
        return;
    }

    // Reserve a 56 MiB sparse virtual image so every RVA sits at its exact native offset!
    constexpr size_t kSparseImageSize = 0x03800000u;
    uint8_t* fake_exe = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kSparseImageSize, MEM_RESERVE, PAGE_NOACCESS));
    check(fake_exe != nullptr, "Reserved sparse 56 MiB virtual image for native-RVA PE slices");
    if (!fake_exe) return;

    // Map all 9 Stage 9C target functions + all internal helpers they call from real stellaris.exe!
    struct PeCodeSlice { uint32_t rva; size_t len; };
    constexpr PeCodeSlice kSlices[] = {
        { 0x0016e4b0u, 0x10u  }, // ret_false
        { 0x001c9600u, 0x10u  }, // ret_true
        { 0x001cad60u, 0x70u  }, // ShipGetCoord (0x001cad60) & ShipGetModNode (0x001cadc0)
        { 0x002d4bc0u, 0x9Cu  }, // CModifierNode::GetModifierValueClamped
        { 0x003aa8f0u, 0x122u }, // SVector2Fixed::LengthSquared
        { 0x0071e6a0u, 0x7Cu  }, // S9C4: CompHasTag440bOrFlag
        { 0x0072aa90u, 0x360u }, // S9C3: CompIsTargetInRangeArc + 0x0072abb0..0x0072ade5 FiringArc
        { 0x00730500u, 0xFDu  }, // S9C5: CompGetAvgDamage
        { 0x00b26340u, 0x1E4u }, // WeaponRollRandomDamage
        { 0x00bb4ef0u, 0x6A6u }, // S9C2: CombatCalcWeaponDamage (incl. 0x00bb4f97)
        { 0x00bb5ef0u, 0xCCu  }, // S9C7: CombatBuildTargetProf
        { 0x00dc46a0u, 0x1E9u }, // S9C6: ShipCalcDefenseStats
        { 0x00dc4f30u, 0x5C0u }, // S9C1: ShipApplyWeaponMods (incl. 0x00dc4f40/5390/53e5)
        { 0x00dc9b50u, 0x2Eu  }, // S9C8: ShipIsTargetAlive
        { 0x00dd1bc0u, 0x20u  }, // CShip::IsDestroyed
        { 0x00e49a80u, 0x397u }, // helper 0x00e49a80 + S9C9 0x00e49cd0..0x00e49e17
        { 0x00e4be70u, 0xD2u  }, // CShipSectionTemplate::MapModifierId
    };

    bool slices_ok = true;
    for (const auto& sl : kSlices) {
        if (!map_pe_slice_at_rva(exe, fake_exe, sl.rva, sl.len)) {
            slices_ok = false;
            std::printf("  [FAIL] Failed mapping PE slice 0x%08x (+0x%zx)\n", sl.rva, sl.len);
        }
    }
    check(slices_ok, "Mapped all 17 real stellaris.exe code slices at native RVAs");

    // Commit data pages for the 6 engine globals referenced via RIP-relative addressing
    const bool globals_ok =
        commit_rva_range(fake_exe, 0x025b66c0u, 64u,     PAGE_READWRITE) &&
        commit_rva_range(fake_exe, 0x0277cc70u, 16u,     PAGE_READWRITE) &&
        commit_rva_range(fake_exe, 0x02a42d50u, 16u,     PAGE_READWRITE) &&
        commit_rva_range(fake_exe, 0x02a44bd0u, 0x340u,  PAGE_READWRITE) &&
        commit_rva_range(fake_exe, 0x033587a8u, 0x2000u, PAGE_READWRITE) &&
        commit_rva_range(fake_exe, 0x03396828u, 16u,     PAGE_READWRITE);
    check(globals_ok, "Committed native-RVA global data pages in sparse test image");

    const uintptr_t base = reinterpret_cast<uintptr_t>(fake_exe);
    MockCombatWorld world{};
    init_mock_combat_world(
        world,
        base + mts::s9::s9c_rva::kS9cStubRetTrue,
        base + mts::s9::s9c_rva::kS9cStubShipGetCoord,
        base + mts::s9::s9c_rva::kS9cStubShipGetModNode,
        base + mts::s9::s9c_rva::kS9cFnShipIsDestroyed);

    // Populate the native-RVA globals so BOTH our fast detours AND the unmodified real
    // stellaris.exe trampolines read the exact same live engine globals!
    *reinterpret_cast<int64_t*>(fake_exe + 0x0277cc70u)        = 0LL; // CFixedPoint::Zero
    *reinterpret_cast<const uint8_t**>(fake_exe + 0x02a42d50u) = world.mod_db_ptr;
    *reinterpret_cast<void**>(fake_exe + 0x033587a8u)          = world.null_ship_ptr;
    *reinterpret_cast<const uint8_t**>(fake_exe + 0x0335a1c8u) = world.ship_pool_ptr;
    *reinterpret_cast<int64_t*>(fake_exe + 0x03396828u)        = 800000LL; // 8.0x max size dmg factor

    // Populate ship class modifier lookup tables at 0x02a44bd0 + 0x29c and + 0x2d8
    for (uint32_t c = 0; c < 8u; ++c) {
        *reinterpret_cast<int32_t*>(fake_exe + 0x02a44bd0u + 0x29cu + c * 4u) = 201;
        *reinterpret_cast<int32_t*>(fake_exe + 0x02a44bd0u + 0x2d8u + c * 4u) = 202;
    }

    // Install ALL 9 live detours with MTS_S9_COMBAT_VERIFY=all!
    mts::hook_engine_init(base);
    set_env_w(L"MTS_OPT_S9C_SHIP_DMGMATH", L"1");
    set_env_w(L"MTS_S9_COMBAT_VERIFY", L"all");

    mts::MtContext ctx{};
    ctx.exe_base = base;
    mts::OptModuleResult init_res = mts::s9::init_s9c_ship_dmgmath(ctx);
    std::printf("  init_s9c: enabled=%d installed=%d ok=%u fail=%u summary=%s\n",
                init_res.enabled ? 1 : 0, init_res.installed ? 1 : 0,
                init_res.hooks_ok, init_res.hooks_failed, init_res.summary);
    check(init_res.enabled && init_res.installed && init_res.hooks_ok == 9u && init_res.hooks_failed == 0u,
          "Installed all 9/9 Stage 9C detours onto real stellaris.exe prologues");

    // Typed function pointers directly to the detoured entry points in fake_exe!
    using FnS9c1 = void (__fastcall*)(void*, int64_t*, const void*, uint64_t, const void*);
    using FnS9c2 = mts::s9::S9cDamageResult* (__fastcall*)(
        mts::s9::S9cDamageResult*, const mts::s9::S9cTargetDefenseState*,
        const mts::s9::S9cResolvedWeaponStats*, const mts::s9::S9cDamageReduction*, uint8_t);
    using FnS9c3 = uint8_t  (__fastcall*)(void*, const int64_t*, const void*);
    using FnS9c4 = uint8_t  (__fastcall*)(void*);
    using FnS9c5 = int64_t* (__fastcall*)(const int64_t*, int64_t*);
    using FnS9c6 = int64_t* (__fastcall*)(void*, int64_t*);
    using FnS9c7 = void*    (__fastcall*)(void*, void*, uint16_t, uint32_t);
    using FnS9c8 = uint8_t  (__fastcall*)(void*);
    using FnS9c9 = int64_t* (__fastcall*)(const void*, int64_t*, int64_t*, const void*, int32_t, uint8_t);

    auto fn_s9c1 = reinterpret_cast<FnS9c1>(base + mts::s9::s9c_rva::kS9cShipApplyWeaponMods);
    auto fn_s9c2 = reinterpret_cast<FnS9c2>(base + mts::s9::s9c_rva::kS9cCombatCalcWeaponDamage);
    auto fn_s9c3 = reinterpret_cast<FnS9c3>(base + mts::s9::s9c_rva::kS9cCompIsTargetInRangeArc);
    auto fn_s9c4 = reinterpret_cast<FnS9c4>(base + mts::s9::s9c_rva::kS9cCompHasTag440bOrFlag);
    auto fn_s9c5 = reinterpret_cast<FnS9c5>(base + mts::s9::s9c_rva::kS9cCompGetAvgDamage);
    auto fn_s9c6 = reinterpret_cast<FnS9c6>(base + mts::s9::s9c_rva::kS9cShipCalcDefenseStats);
    auto fn_s9c7 = reinterpret_cast<FnS9c7>(base + mts::s9::s9c_rva::kS9cCombatBuildTargetProf);
    auto fn_s9c8 = reinterpret_cast<FnS9c8>(base + mts::s9::s9c_rva::kS9cShipIsTargetAlive);
    auto fn_s9c9 = reinterpret_cast<FnS9c9>(base + mts::s9::s9c_rva::kS9cSecTmplApplyModMult);

    // Run 8 concurrent worker threads x 1,000 iterations x 9 detours = 72,000 live shadow-verified calls!
    constexpr int kThreads = 8;
    constexpr int kItersPerThread = 1000;
    std::vector<std::thread> workers;
    workers.reserve(kThreads);

    for (int tid = 0; tid < kThreads; ++tid) {
        workers.emplace_back([&, tid]() {
            std::mt19937_64 rng(0x59C000ULL + static_cast<uint64_t>(tid) * 0x9E3779B97F4A7C15ULL);

            int64_t arr58[6] = { 15000, -10000, 25000, 30000, -5000, 40000 };
            int64_t arr60[4] = { 12000, 18000, -8000, 22000 };
            alignas(16) uint8_t mults_buf[0x68] = {};
            int64_t* m64 = reinterpret_cast<int64_t*>(mults_buf);
            m64[0] = 125000; // base mult
            m64[1] = 110000;
            m64[2] = 95000;
            m64[3] = 130000;
            m64[4] = 15000;
            m64[5] = 105000;
            m64[6] = -5000;
            m64[7] = 120000;
            m64[8] = 50000;  // tag 0x440b bonus

            uint8_t immune_obj[0x1300] = {};
            immune_obj[0x229]  = 0u;
            immune_obj[0x12d8] = 4u;

            for (int it = 0; it < kItersPerThread; ++it) {
                // 1. S9C1 (0x00dc4f30): Titan & Corvette stats + rotating flag bitmasks
                const int64_t* p58 = (it & 1) ? arr58 : nullptr;
                const int64_t* p60 = (it & 2) ? arr60 : nullptr;
                std::memcpy(mults_buf + 0x58, &p58, 8);
                std::memcpy(mults_buf + 0x60, &p60, 8);

                int64_t io_stats[7] = {
                    static_cast<int64_t>(rng() % 20000000000ULL) - 100000000LL, // > 0xb504f333!
                    static_cast<int64_t>(rng() % 30000000000ULL),
                    static_cast<int64_t>(rng() % 8000000000ULL),
                    static_cast<int64_t>(rng() % 500000ULL),
                    static_cast<int64_t>(rng() % 500000ULL),
                    static_cast<int64_t>(rng() % 200000ULL),
                    static_cast<int64_t>(rng() % 200000ULL),
                };
                const uint64_t packed_flags =
                    (static_cast<uint64_t>(rng() & 0xFFFFULL) << 32) |
                    static_cast<uint64_t>((it & 4) ? 204u : 999u);
                fn_s9c1(world.ship, io_stats, mults_buf, packed_flags, world.weapon_comp);

                // 2. S9C2 (0x00bb4ef0): Shields, Armor, Penetration, Hardening, Size Factor, Immune & Titan values
                alignas(16) mts::s9::S9cDamageResult dmg_out;
                std::memset(&dmg_out, 0x5A, sizeof(dmg_out)); // non-zero poison in padding +0x02..+0x07!
                mts::s9::S9cTargetDefenseState tdef{};
                tdef.cur_shields      = (it % 5 == 0) ? 0LL : static_cast<int64_t>(rng() % 15000000000ULL);
                tdef.cur_armor        = (it % 4 == 0) ? 0LL : static_cast<int64_t>(rng() % 15000000000ULL);
                tdef.size_factor      = static_cast<int64_t>(rng() % 1200000ULL);
                tdef.shield_hardening = static_cast<int64_t>(rng() % 150000ULL) - 20000LL;
                tdef.armor_hardening  = static_cast<int64_t>(rng() % 150000ULL) - 20000LL;

                mts::s9::S9cResolvedWeaponStats wpn{};
                wpn.min_dmg          = static_cast<int64_t>(rng() % 12000000000ULL); // up to 120,000 dmg (> 0xb504f333)
                wpn.dmg_spread       = static_cast<int64_t>(rng() % 8000000000ULL);
                wpn.hull_mult        = static_cast<int64_t>(rng() % 300000ULL) - 25000LL;
                wpn.armor_mult       = static_cast<int64_t>(rng() % 300000ULL) - 25000LL;
                wpn.shield_mult      = static_cast<int64_t>(rng() % 300000ULL) - 25000LL;
                wpn.armor_pen        = static_cast<int64_t>(rng() % 150000ULL) - 10000LL;
                wpn.shield_pen       = static_cast<int64_t>(rng() % 150000ULL) - 10000LL;
                wpn.size_damage_mult = (it & 1) ? static_cast<int64_t>(rng() % 200000ULL) : 0LL;
                wpn.special_obj      = (it % 31 == 0) ? immune_obj : nullptr;

                mts::s9::S9cDamageReduction dred{};
                dred.flat_red = (it % 11 == 0) ? 9000000000LL : static_cast<int64_t>(rng() % 50000000ULL);
                dred.pct_red  = static_cast<int64_t>(rng() % 120000ULL) - 20000LL;
                fn_s9c2(&dmg_out, &tdef, &wpn, &dred, 0u);

                // 3. S9C3 (0x0072aa90): Range check (both < 0x2710 underflow zone and long-range combat)
                alignas(16) int64_t range_sq[2] = {
                    (it % 7 == 0) ? 100000LL : 0LL,
                    5000000000LL
                };
                alignas(16) int64_t target_coord[3] = {
                    0LL,
                    12500000LL + ((it % 9 == 0) ? static_cast<int64_t>(rng() % 9000ULL) : (static_cast<int64_t>(rng() % 60000000ULL) - 30000000LL)),
                    -8400000LL + ((it % 9 == 0) ? static_cast<int64_t>(rng() % 9000ULL) : (static_cast<int64_t>(rng() % 60000000ULL) - 30000000LL)),
                };
                fn_s9c3(world.weapon_comp, range_sq, target_coord);

                // 4. S9C4 (0x0071e6a0)
                fn_s9c4(world.weapon_comp);

                // 5. S9C5 (0x00730500)
                const int64_t dr[2] = { wpn.min_dmg, wpn.dmg_spread };
                int64_t avg_out = 0;
                fn_s9c5(dr, &avg_out);

                // 6. S9C6 (0x00dc46a0)
                int64_t def5[5] = {};
                fn_s9c6(world.ship, def5);

                // 7. S9C7 (0x00bb5ef0)
                alignas(16) uint8_t prof[64];
                std::memset(prof, 0xA5, sizeof(prof));
                fn_s9c7(prof, world.ship, static_cast<uint16_t>(it & 0xFFFF), static_cast<uint32_t>(it * 17));

                // 8. S9C8 (0x00dc9b50): ship_iface20 == world.ship + 0x20
                fn_s9c8(world.ship + 0x20);

                // 9. S9C9 (0x00e49cd0): mapped, unmapped, negated & INT32_MAX sentinel
                int64_t io_v   = static_cast<int64_t>(rng() % 10000000000ULL);
                int64_t mult_o = 0;
                const int32_t bmod = (it % 17 == 0) ? INT32_MAX : ((it & 1) ? 0x4a : 0x2f);
                fn_s9c9(world.sec_tmpl, &mult_o, &io_v, world.ship + 0xb88, bmod, static_cast<uint8_t>(it & 1));
            }
        });
    }
    for (auto& th : workers) {
        th.join();
    }

    // Single-thread adversarial structural variants under live MTS_S9_COMBAT_VERIFY=all:
    //   - S9C1 with tag_cnt == 0 and tag_cnt == 11 (>8 chunked AVX2 path + duplicate tag IDs)
    //   - S9C4 with p7f0[0xef]=1, p7f0[0xee]=1, and vt_sub7f0[1]=ret_false
    //   - S9C8 with cur_hull == 0 and destroyed flag bit 3 set
    {
        alignas(16) uint8_t tags11[0x48 * 11] = {};
        for (int k = 0; k < 11; ++k) {
            const uint32_t tt = (k == 9) ? mts::s9::s9c_rva::kS9cTag440b : static_cast<uint32_t>(0x1000 + k);
            const int32_t  mid = (k & 1) ? 201 : 202; // duplicate requested modifier IDs!
            std::memcpy(tags11 + static_cast<size_t>(k) * 0x48u + 0x00u, &tt, 4);
            std::memcpy(tags11 + static_cast<size_t>(k) * 0x48u + 0x38u, &mid, 4);
        }
        alignas(16) uint8_t comp_var[0x860];
        std::memcpy(comp_var, world.weapon_comp, sizeof(comp_var));
        uint8_t* p_tags11 = tags11;
        std::memcpy(comp_var + 0x838, &p_tags11, 8);

        int64_t arr58[6] = { 10000, 20000, 30000, 40000, 50000, 60000 };
        alignas(16) uint8_t mults_buf[0x68] = {};
        int64_t* m64 = reinterpret_cast<int64_t*>(mults_buf);
        for (int k = 0; k < 9; ++k) m64[k] = 100000 + k * 5000;
        const int64_t* p58 = arr58;
        std::memcpy(mults_buf + 0x58, &p58, 8);

        for (int32_t tc : { 0, 1, 7, 8, 11 }) {
            std::memcpy(comp_var + 0x844, &tc, 4);
            int64_t io_stats[7] = { 9000000000LL, 12000000000LL, 4000000000LL, 100000LL, 100000LL, 50000LL, 50000LL };
            fn_s9c1(world.ship, io_stats, mults_buf, (0x03FFULL << 32) | 204ULL, comp_var);
        }

        // S9C4 flag short-circuits against real 0x0071e6a0
        world.comp_sub7f0[0xef] = 1u;
        check(fn_s9c4(world.weapon_comp) == 0u, "S9C4 p7f0[0xef]=1 short-circuits to 0 matching real PE");
        world.comp_sub7f0[0xef] = 0u;
        world.comp_sub7f0[0xee] = 1u;
        check(fn_s9c4(world.weapon_comp) == 1u, "S9C4 p7f0[0xee]=1 short-circuits to 1 matching real PE");
        world.comp_sub7f0[0xee] = 0u;
        world.vt_sub7f0[1] = base + mts::s9::s9c_rva::kS9cStubRetFalse;
        check(fn_s9c4(world.weapon_comp) == 0u, "S9C4 vt_sub7f0[1]=ret_false short-circuits to 0 matching real PE");
        world.vt_sub7f0[1] = base + mts::s9::s9c_rva::kS9cStubRetTrue;

        // S9C8 dead ship variants against real 0x00dc9b50 + 0x00dd1bc0
        uint32_t dead_flags = 0x10884u | 0x8u;
        std::memcpy(world.ship + 0x510, &dead_flags, 4);
        check(fn_s9c8(world.ship + 0x20) == 0u, "S9C8 destroyed bit3=1 returns 0 matching real PE");
        dead_flags = 0x10884u;
        std::memcpy(world.ship + 0x510, &dead_flags, 4);
        int64_t zero_hull = 0;
        std::memcpy(world.ship + 0xb00, &zero_hull, 8);
        check(fn_s9c8(world.ship + 0x20) == 0u, "S9C8 cur_hull=0 returns 0 matching real PE");
        const int64_t restore_hull = 6500000000LL;
        std::memcpy(world.ship + 0xb00, &restore_hull, 8);
    }

    const mts::s9::S9cShipDmgMathStatsSnapshot snap = mts::s9::get_s9c_ship_dmgmath_stats();
    std::printf(
        "  Live PE Shadow-Verify: checks=%llu, mismatches=%llu (s9c1=%llu devirt=%llu avx2=%llu, s9c2=%llu, s9c3=%llu)\n",
        static_cast<unsigned long long>(snap.verify_checks),
        static_cast<unsigned long long>(snap.verify_mismatches),
        static_cast<unsigned long long>(snap.s9c1_calls),
        static_cast<unsigned long long>(snap.s9c1_devirt_hits),
        static_cast<unsigned long long>(snap.s9c1_avx2_batches),
        static_cast<unsigned long long>(snap.s9c2_calls),
        static_cast<unsigned long long>(snap.s9c3_calls));

    check(snap.verify_checks >= 72010u, "Executed >= 72,010 live shadow-verified PE detour calls across 8 threads + edge variants");
    check(snap.verify_mismatches == 0u, "0 / 72,010+ live shadow-verifier mismatches against REAL stellaris.exe!");
    check(snap.s9c1_devirt_hits == 8005u && snap.s9c8_devirt_hits == 8001u,
          "100% CShip devirtualization hit rate on S9C1 and S9C8");

    // Verify JSON telemetry formatting
    char jbuf[2048] = {};
    size_t jpos = 0;
    mts::s9::append_s9c_ship_dmgmath_json(jbuf, sizeof(jbuf), &jpos);
    check(std::strstr(jbuf, "\"enabled\": true") != nullptr &&
          std::strstr(jbuf, "\"installed\": true") != nullptr &&
          std::strstr(jbuf, "\"hooks_ok\": 9") != nullptr &&
          std::strstr(jbuf, "\"verify_mismatches\": 0") != nullptr,
          "append_s9c_ship_dmgmath_json emits valid complete telemetry JSON");

    // Clean dynamic unload & verify atomic budget cap (MTS_S9_COMBAT_VERIFY=25)
    mts::mts_uninstall_all_detours();
    mts::s9::shutdown_s9c_ship_dmgmath(false);

    set_env_w(L"MTS_S9_COMBAT_VERIFY", L"25");
    mts::OptModuleResult bud_res = mts::s9::init_s9c_ship_dmgmath(ctx);
    check(bud_res.installed && bud_res.hooks_ok == 9u, "Re-installed 9/9 detours with MTS_S9_COMBAT_VERIFY=25");

    for (int i = 0; i < 100; ++i) {
        const int64_t dr[2] = { 100000LL * i, 250000LL };
        int64_t out_v = 0;
        fn_s9c5(dr, &out_v);
    }
    const auto bud_snap = mts::s9::get_s9c_ship_dmgmath_stats();
    // Note: fetch_add increments once on the 26th check that sees < 25 or stays == 26 if overshot, wait:
    // Single-threaded: prev=0..24 (<25), then load() == 25 >= 25 stops immediately -> verify_checks == 25!
    check(bud_snap.verify_checks == 25u && bud_snap.verify_mismatches == 0u,
          "Atomic verify budget MTS_S9_COMBAT_VERIFY=25 stops cleanly at exact 25 checks with 0 RFOs thereafter");

    // Test random-roll path (use_random_roll=1) on S9C2 against real 0x00bb4ef0 + 0x00b26340!
    // Map deterministic CRandom stub (`mov eax, 737; ret`) at native RVA 0x01c3e010 so real 0x00bb4f47 calls it too!
    const bool rng_stub_ok = commit_rva_range(fake_exe, 0x01c3e010u, 16u, PAGE_EXECUTE_READWRITE);
    check(rng_stub_ok, "Committed native-RVA 0x01c3e010 stub page for S9C2 random-roll parity test");
    if (rng_stub_ok) {
        const uint8_t stub_737[] = { 0xB8u, 0xE1u, 0x02u, 0x00u, 0x00u, 0xC3u }; // mov eax, 737; ret
        std::memcpy(fake_exe + 0x01c3e010u, stub_737, sizeof(stub_737));
        FlushInstructionCache(GetCurrentProcess(), fake_exe + 0x01c3e010u, sizeof(stub_737));

        mts::s9::S9cDamageResult rnd_fast{};
        mts::s9::S9cTargetDefenseState rnd_def{ 1000000LL, 1000000LL, 100000LL, 0LL, 0LL };
        mts::s9::S9cResolvedWeaponStats rnd_wpn{ 2000000LL, 4000000LL, 100000LL, 100000LL, 100000LL, 0LL, 0LL, 0LL, 0LL, nullptr };
        mts::s9::S9cDamageReduction rnd_red{ 0LL, 0LL };
        fn_s9c2(&rnd_fast, &rnd_def, &rnd_wpn, &rnd_red, 1u);

        // Uninstall detours and call raw unmodified 0x00bb4ef0 with use_random_roll=1 on identical inputs!
        mts::mts_uninstall_all_detours();
        mts::s9::S9cDamageResult rnd_real{};
        fn_s9c2(&rnd_real, &rnd_def, &rnd_wpn, &rnd_red, 1u);

        const int64_t expected_roll = mts::s9::s9c_weapon_roll_dmg_exact(2000000LL, 4000000LL, 737);
        check(std::memcmp(&rnd_fast, &rnd_real, sizeof(rnd_fast)) == 0 &&
              rnd_fast.b0 == 1u && rnd_fast.b1 == 0u &&
              rnd_fast.shield_raw == expected_roll &&
              rnd_fast.armor_raw == (expected_roll - 1000000LL) &&
              rnd_fast.hull_dmg == (expected_roll - 2000000LL),
              "S9C2 use_random_roll=1 matches unmodified REAL stellaris.exe 0x00bb4ef0 bit-for-bit");
    }

    mts::mts_uninstall_all_detours();
    mts::s9::shutdown_s9c_ship_dmgmath(false);
    set_env_w(L"MTS_OPT_S9C_SHIP_DMGMATH", nullptr);
    set_env_w(L"MTS_S9_COMBAT_VERIFY", nullptr);
    VirtualFree(fake_exe, 0, MEM_RELEASE);
}

// ============================================================================
// [Test 6] Hermetic CI Synthetic Detour + INI Config Test (zero stellaris.exe dependency)
// ============================================================================
void test_hermetic_ci_mock_lifecycle() {
    std::printf("[Test 6] Hermetic CI synthetic detour & INI config lifecycle...\n");

    set_env_w(L"MTS_OPT_S9C_SHIP_DMGMATH", nullptr);
    set_env_w(L"MTS_S9_COMBAT_VERIFY", nullptr);
    const char* ini_text = "MTS_OPT_S9C_SHIP_DMGMATH=1\nMTS_S9_COMBAT_VERIFY=10\n";
    const mts::IniLoadResult ini_res = mts::config_apply_ini_buffer(ini_text, std::strlen(ini_text));
    check(ini_res.keys_loaded == 2u, "config_apply_ini_buffer loaded MTS_OPT_S9C_SHIP_DMGMATH and MTS_S9_COMBAT_VERIFY");

    uint8_t* syn_base = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x01000000u, MEM_RESERVE, PAGE_NOACCESS));
    check(syn_base != nullptr, "Reserved hermetic synthetic image");
    if (!syn_base) return;

    const bool pg_ok = commit_rva_range(syn_base, mts::s9::s9c_rva::kS9cCompGetAvgDamage, 64u, PAGE_EXECUTE_READWRITE);
    check(pg_ok, "Committed synthetic S9C5 page");
    if (pg_ok) {
        const mts::s9::S9cShipDmgMathVerifyEntry* tbl = nullptr;
        const size_t n = mts::s9::get_s9c_ship_dmgmath_verify_table(&tbl);
        for (size_t i = 0; i < n; ++i) {
            if (tbl[i].rva == mts::s9::s9c_rva::kS9cCompGetAvgDamage) {
                uint8_t* dst = syn_base + tbl[i].rva;
                std::memcpy(dst, tbl[i].expected_bytes, 12u);
                const uint8_t tail[] = {
                    0x49, 0x08,                         // finish `mov r9, [rcx + 8]`
                    0x49, 0x8b, 0xc1,                   // mov rax, r9
                    0x48, 0xc1, 0xe8, 0x3f,             // shr rax, 63
                    0x49, 0x03, 0xc1,                   // add rax, r9
                    0x48, 0xd1, 0xf8,                   // sar rax, 1  (exact r9 / 2 trunc toward zero!)
                    0x48, 0x03, 0x01,                   // add rax, [rcx]
                    0x48, 0x89, 0x02,                   // mov [rdx], rax
                    0x48, 0x8b, 0xc2,                   // mov rax, rdx
                    0x48, 0x8b, 0x5c, 0x24, 0x08,       // mov rbx, [rsp + 8]
                    0x48, 0x8b, 0x7c, 0x24, 0x10,       // mov rdi, [rsp + 0x10]
                    0xc3                                // ret
                };
                std::memcpy(dst + 12u, tail, sizeof(tail));
                FlushInstructionCache(GetCurrentProcess(), dst, 12u + sizeof(tail));
            }
        }

        set_env_w(L"MTS_OPT_S9C_WEAPON_MODS",  L"0");
        set_env_w(L"MTS_OPT_S9C_COMBAT_RULES", L"0");
        set_env_w(L"MTS_OPT_S9C_RANGE_CHECK",  L"0");
        set_env_w(L"MTS_OPT_S9C_COMP_TAG",     L"0");
        set_env_w(L"MTS_OPT_S9C_AVG_DMG",      L"1");
        set_env_w(L"MTS_OPT_S9C_SHIP_DEFENSE", L"0");
        set_env_w(L"MTS_OPT_S9C_TARGET_ALIVE", L"0");

        const uintptr_t base = reinterpret_cast<uintptr_t>(syn_base);
        mts::hook_engine_init(base);
        mts::MtContext ctx{};
        ctx.exe_base = base;
        const mts::OptModuleResult res = mts::s9::init_s9c_ship_dmgmath(ctx);
        check(res.enabled && res.installed && res.hooks_ok == 1u && res.hooks_failed == 0u,
              "Hermetic CI single-detour S9C5 installed cleanly (1/1)");

        using FnS9c5 = int64_t* (__fastcall*)(const int64_t*, int64_t*);
        auto fn5 = reinterpret_cast<FnS9c5>(base + mts::s9::s9c_rva::kS9cCompGetAvgDamage);
        for (int i = -20; i < 20; ++i) {
            const int64_t dr[2] = { 500000LL * i, -100003LL * i };
            int64_t out_v = 0;
            fn5(dr, &out_v);
        }
        const auto st = mts::s9::get_s9c_ship_dmgmath_stats();
        check(st.s9c5_calls == 40u && st.verify_checks == 10u && st.verify_mismatches == 0u,
              "Hermetic CI S9C5 ran 40 calls with INI budget=10 and 0 mismatches");

        mts::mts_uninstall_all_detours();
        mts::s9::shutdown_s9c_ship_dmgmath(false);
    }

    set_env_w(L"MTS_OPT_S9C_SHIP_DMGMATH", nullptr);
    set_env_w(L"MTS_S9_COMBAT_VERIFY",     nullptr);
    set_env_w(L"MTS_OPT_S9C_WEAPON_MODS",  nullptr);
    set_env_w(L"MTS_OPT_S9C_COMBAT_RULES", nullptr);
    set_env_w(L"MTS_OPT_S9C_RANGE_CHECK",  nullptr);
    set_env_w(L"MTS_OPT_S9C_COMP_TAG",     nullptr);
    set_env_w(L"MTS_OPT_S9C_AVG_DMG",      nullptr);
    set_env_w(L"MTS_OPT_S9C_SHIP_DEFENSE", nullptr);
    set_env_w(L"MTS_OPT_S9C_TARGET_ALIVE", nullptr);
    VirtualFree(syn_base, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("=== Stage 9C (opt_s9c_ship_dmgmath) Unit & Real-PE Parity Suite ===\n");
    test_verify_table_and_contract();
    test_fixed_mul_vs_real_pe();
    test_pic_kernels_vs_real_pe();
    test_avx2_multi_mod_lookup();
    test_live_pe_detours_and_shadow_verify();
    test_hermetic_ci_mock_lifecycle();

    std::printf("\n=== Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
