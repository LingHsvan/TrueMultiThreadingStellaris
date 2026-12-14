// Standalone verification, PE64/Capstone static audit, real v3.14 machine-code
// cross-checks, and 8-thread cross-heap mimalloc stress suite for:
//   - mts::v314::opt_v314_allocator
//   - mts::v314::opt_v314_fastmath

#include "hook.h"
#include "mt_module.h"
#include "v314/opt_v314_allocator.h"
#include "v314/opt_v314_fastmath.h"

#include <mimalloc.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <emmintrin.h>
#include <fstream>
#include <iterator>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* fmt, ...) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "  [FAIL] ");
        va_list ap;
        va_start(ap, fmt);
        std::vfprintf(stderr, fmt, ap);
        va_end(ap);
        std::fprintf(stderr, "\n");
    }
}

void test_logf(const char* fmt, ...) {
    std::printf("  [LOG] ");
    va_list ap;
    va_start(ap, fmt);
    std::vprintf(fmt, ap);
    va_end(ap);
    std::printf("\n");
}

constexpr const char* kStellarisV314DirExe = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_3.14\\stellaris.exe";
constexpr const char* kStellarisDefaultExe = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
std::string g_v314_exe_path;

bool is_v314_pe_on_disk(const char* exe_path) {
    if (!exe_path || !exe_path[0]) return false;
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) return false;
    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    return static_cast<bool>(f) &&
           nt.Signature == IMAGE_NT_SIGNATURE &&
           nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
           nt.FileHeader.TimeDateStamp == 0x67e6baf7u;
}

std::string resolve_v314_stellaris_exe() {
    char env_buf[1024]{};
    const DWORD env_len = GetEnvironmentVariableA("STELLARIS_V314_EXE", env_buf, sizeof(env_buf));
    if (env_len > 0 && env_len < sizeof(env_buf)) {
        if (_stricmp(env_buf, "NONE") == 0 || _stricmp(env_buf, "0") == 0 || _stricmp(env_buf, "SKIP") == 0) {
            return {};
        }
        return is_v314_pe_on_disk(env_buf) ? std::string(env_buf) : std::string();
    }
    if (is_v314_pe_on_disk(kStellarisV314DirExe)) return kStellarisV314DirExe;
    if (is_v314_pe_on_disk(kStellarisDefaultExe)) return kStellarisDefaultExe;
    return {};
}

struct PeInfo {
    bool valid = false;
    uint32_t time_date_stamp = 0;
    uint32_t size_of_image = 0;
    std::vector<IMAGE_SECTION_HEADER> sections;
    std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY> pdata;
};

bool load_pe_info(const char* exe_path, PeInfo* out) {
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;

    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;

    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (!f || nt.Signature != IMAGE_NT_SIGNATURE) return false;

    out->time_date_stamp = nt.FileHeader.TimeDateStamp;
    out->size_of_image   = nt.OptionalHeader.SizeOfImage;
    out->sections.resize(nt.FileHeader.NumberOfSections);
    f.read(reinterpret_cast<char*>(out->sections.data()),
           static_cast<std::streamsize>(out->sections.size() * sizeof(IMAGE_SECTION_HEADER)));
    if (!f) return false;

    auto rva_to_off = [&](uint32_t rva, uint32_t len) -> uint32_t {
        for (const auto& s : out->sections) {
            const uint32_t va = s.VirtualAddress;
            const uint32_t sz = (s.Misc.VirtualSize > s.SizeOfRawData) ? s.Misc.VirtualSize : s.SizeOfRawData;
            if (rva >= va && rva + len <= va + sz) {
                return s.PointerToRawData + (rva - va);
            }
        }
        return 0;
    };

    const auto& exc = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc.VirtualAddress && exc.Size >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
        const uint32_t off = rva_to_off(exc.VirtualAddress, exc.Size);
        if (off) {
            const size_t cnt = exc.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
            out->pdata.resize(cnt);
            f.seekg(off, std::ios::beg);
            f.read(reinterpret_cast<char*>(out->pdata.data()),
                   static_cast<std::streamsize>(cnt * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)));
        }
    }

    out->valid = true;
    return true;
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
            const uint32_t file_off = s.PointerToRawData + (rva - va);
            f.seekg(file_off, std::ios::beg);
            f.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len));
            return static_cast<bool>(f);
        }
    }
    return false;
}

bool has_enclosing_pdata(const PeInfo& pe, uint32_t rva, bool* out_exact_start) {
    for (const auto& rf : pe.pdata) {
        if (rf.BeginAddress <= rva && rva < rf.EndAddress) {
            if (out_exact_start) *out_exact_start = (rf.BeginAddress == rva);
            return true;
        }
    }
    if (out_exact_start) *out_exact_start = false;
    return false;
}

bool verify_hook_bytes_and_prologue(const char* exe_path, const char* name, const PeInfo& pe, uint32_t rva,
                                    const uint8_t* expected_sig, size_t sig_len) {
    uint8_t actual[32] = {};
    if (!read_pe_rva_bytes(exe_path, rva, actual, sizeof(actual))) {
        std::printf("  [FAIL] %-20s RVA=0x%08x: failed to read PE bytes\n", name, rva);
        return false;
    }
    const bool sig_ok = (std::memcmp(actual, expected_sig, sig_len) == 0);
    bool exact_pdata = false;
    const bool in_pdata = has_enclosing_pdata(pe, rva, &exact_pdata);

    uint32_t stolen = 0;
    bool short_br = false;
    bool ret_in   = false;
    bool dec_ok   = true;
    while (stolen < 5u) {
        const mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen, sizeof(actual) - stolen);
        if (!d.valid || d.len == 0) {
            dec_ok = false;
            break;
        }
        if (d.is_short_br) short_br = true;
        if (d.is_ret) ret_in = true;
        stolen += d.len;
    }

    const bool ok = sig_ok && in_pdata && dec_ok && (stolen >= 5u) && !short_br && !ret_in;
    std::printf("  [%s] %-20s RVA=0x%08x pdata=%d(exact=%d) sig=%d stolen=%uB shbr=%d ret=%d\n",
                ok ? "PASS" : "FAIL", name, rva,
                in_pdata ? 1 : 0, exact_pdata ? 1 : 0, sig_ok ? 1 : 0,
                stolen, short_br ? 1 : 0, ret_in ? 1 : 0);
    return ok;
}

// ============================================================================
// [Test 1] PE64 Header, Signature, .pdata & Prologue Safety Check (11+1 sites)
// ============================================================================
void test_v314_pe_and_prologues() {
    std::printf("\n=== [Test 1] Stellaris v3.14.1592653 (b9c5) PE64 & Prologue Verification ===\n");
    size_t alloc_cnt = 0;
    const auto* alloc_specs = mts::v314::get_stellaris_allocator_hook_specs(&alloc_cnt);
    check(alloc_cnt == 7u && alloc_specs != nullptr, "Allocator hook table has 7 entries (got %zu)", alloc_cnt);

    const mts::v314::FastmathHookVerifyEntry* fm_specs = nullptr;
    const size_t fm_cnt = mts::v314::get_fastmath_verify_table(&fm_specs);
    check(fm_cnt == 4u && fm_specs != nullptr, "FastMath hook table has 4 entries (got %zu)", fm_cnt);

    if (g_v314_exe_path.empty()) {
        std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    PeInfo pe{};
    const bool loaded = load_pe_info(g_v314_exe_path.c_str(), &pe);
    check(loaded, "Loaded PE64 info from %s", g_v314_exe_path.c_str());
    if (!loaded) return;

    check(pe.time_date_stamp == 0x67e6baf7u,
          "v3.14 TimeDateStamp == 0x67e6baf7 (got 0x%08x)", pe.time_date_stamp);
    check(pe.size_of_image == 0x03011000u,
          "v3.14 SizeOfImage == 0x03011000 (got 0x%08x)", pe.size_of_image);
    check(!pe.pdata.empty(), "v3.14 .pdata exception table loaded (%zu entries)", pe.pdata.size());

    // Verify 5-byte _free_base null-check prefix at 0x01c83a20
    uint8_t free_prefix[5] = {};
    const uint8_t exp_prefix[5] = { 0x48, 0x85, 0xc9, 0x74, 0x37 };
    const bool pfx_read = read_pe_rva_bytes(
        g_v314_exe_path.c_str(), mts::v314::allocator_rva::kFreeBaseEntry, free_prefix, 5u);
    check(pfx_read && std::memcmp(free_prefix, exp_prefix, 5u) == 0,
          "_free_base null-check prefix at 0x01c83a20 matches {48 85 c9 74 37}");

    // Verify all 7 allocator hooks
    for (size_t i = 0; i < alloc_cnt; ++i) {
        const auto& s = alloc_specs[i];
        check(verify_hook_bytes_and_prologue(g_v314_exe_path.c_str(), s.name, pe, s.rva, s.expected_sig, s.sig_len),
              "Allocator hook %s @ 0x%08x", s.name, s.rva);
    }

    // Verify all 4 fastmath hooks
    for (size_t i = 0; i < fm_cnt; ++i) {
        const auto& s = fm_specs[i];
        check(verify_hook_bytes_and_prologue(g_v314_exe_path.c_str(), s.name, pe, s.rva, s.expected_bytes, s.len),
              "FastMath hook %s @ 0x%08x", s.name, s.rva);
    }
}

// ============================================================================
// [Test 2] Exhaustive 0..157080 Sin_QuarterTurn + Sin/Cos vs REAL v3.14 Code
// ============================================================================
void test_v314_trig_vs_real_exe() {
    std::printf("\n=== [Test 2] Exhaustive Sin_QuarterTurn (0..157080) & Sin/Cos vs REAL v3.14 Code ===\n");
    std::vector<int32_t> lut(mts::v314::kSinLutSize, 0);
    mts::v314::build_sin_quarter_lut(lut.data());

    int taylor_mm = 0;
    for (size_t i = 0; i < mts::v314::kSinLutSize; ++i) {
        if (static_cast<int64_t>(lut[i]) != mts::v314::sin_quarter_taylor_exact(static_cast<int64_t>(i))) {
            ++taylor_mm;
        }
    }
    check(taylor_mm == 0, "All 157,081 LUT entries match sin_quarter_taylor_exact");
    check(lut[0] == 0, "lut[0] == 0");
    check(mts::v314::fixed_sin_lut(0LL, lut.data()) == 0LL &&
          mts::v314::fixed_cos_lut(0LL, lut.data()) == static_cast<int64_t>(lut[157080]),
          "Synthetic Sin(0)==0 and Cos(0)==lut[157080]");
    std::printf("  lut[157080] = %d\n", lut[157080]);

    if (g_v314_exe_path.empty()) {
        std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    // Extract 100% PIC trig block 0x0177cc60..0x0177ceeb (0x28b bytes) from v3.14 stellaris.exe
    constexpr uint32_t kStart = 0x0177cc60u;
    constexpr size_t   kLen   = 0x28bu;
    uint8_t* real_trig = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(real_trig != nullptr, "VirtualAlloc RWX for real v3.14 trig block");
    if (!real_trig) return;

    const bool ok = read_pe_rva_bytes(g_v314_exe_path.c_str(), kStart, real_trig, kLen);
    check(ok, "Loaded real v3.14 bytes 0x0177cc60..0x0177ceeb");
    if (ok) {
        FlushInstructionCache(GetCurrentProcess(), real_trig, kLen);
        using QSinFn   = int64_t* (__fastcall*)(int64_t* out, const int64_t* in);
        using SinCosFn = int64_t* (__fastcall*)(const int64_t* in, int64_t* out);

        auto real_qsin = reinterpret_cast<QSinFn>(real_trig + (0x0177cc60u - kStart));
        auto real_sin  = reinterpret_cast<SinCosFn>(real_trig + (0x0177cd90u - kStart));
        auto real_cos  = reinterpret_cast<SinCosFn>(real_trig + (0x0177ce40u - kStart));

        int qsin_mm = 0;
        for (size_t i = 0; i < mts::v314::kSinLutSize; ++i) {
            const int64_t in_v = static_cast<int64_t>(i);
            int64_t out_v = 0;
            real_qsin(&out_v, &in_v);
            if (out_v != static_cast<int64_t>(lut[i])) {
                ++qsin_mm;
            }
        }
        check(qsin_mm == 0, "0 / 157,081 mismatches vs REAL v3.14 Sin_QuarterTurn (0x0177cc60)");

        const int64_t edge_angles[] = {
            0, 1, -1, 157079, 157080, 157081, -157080,
            314158, 314159, 314160, 314200, -314159, -314200,
            628318, 628319, 628320, -628319, -628320,
            10000000LL, -10000000LL, 123456789LL, -987654321LL,
            INT64_MIN, INT64_MIN + 1, INT64_MAX - 0x26598LL, INT64_MAX
        };
        int edge_mm = 0;
        for (int64_t a : edge_angles) {
            int64_t s_real = 0, c_real = 0;
            real_sin(&a, &s_real);
            real_cos(&a, &c_real);
            if (mts::v314::fixed_sin_lut(a, lut.data()) != s_real) ++edge_mm;
            if (mts::v314::fixed_cos_lut(a, lut.data()) != c_real) ++edge_mm;
        }
        check(edge_mm == 0, "0 edge-case Sin/Cos mismatches vs REAL v3.14 0x0177cd90 & 0x0177ce40");

        std::mt19937_64 rng(0x3141592653ULL);
        int rand_mm = 0;
        for (int i = 0; i < 50000; ++i) {
            const int64_t a = static_cast<int64_t>(rng() % 4000000ULL) - 2000000LL;
            int64_t s_real = 0, c_real = 0;
            real_sin(&a, &s_real);
            real_cos(&a, &c_real);
            if (mts::v314::fixed_sin_lut(a, lut.data()) != s_real) ++rand_mm;
            if (mts::v314::fixed_cos_lut(a, lut.data()) != c_real) ++rand_mm;
        }
        check(rand_mm == 0, "0 / 100,000 random Sin/Cos mismatches vs REAL v3.14 0x0177cd90 & 0x0177ce40");
    }

    VirtualFree(real_trig, 0, MEM_RELEASE);
}

// ============================================================================
// [Test 3] CRandom::GenerateBatch O(1) Counter-PRNG vs REAL v3.14 Machine Code
// ============================================================================
void test_v314_crandom_vs_real_exe() {
    std::printf("\n=== [Test 3] S4M4 Counter-PRNG vs REAL v3.14 0x0166f5a0 Machine Code (100,000+ pairs) ===\n");
    check((mts::v314::crandom_eval_exact(42u, 0u) & 0x80000000u) == 0u &&
          mts::v314::crandom_eval_exact(42u, 0u) != mts::v314::crandom_eval_exact(42u, 1u),
          "Synthetic crandom_eval_exact 31-bit non-negative invariant");

    if (g_v314_exe_path.empty()) {
        std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    uint8_t* exec_mem = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(exec_mem != nullptr, "VirtualAlloc RWX for real v3.14 CRandom kernel");
    if (!exec_mem) return;

    // Extract real v3.14 CRandom::GenerateBatch kernel slices:
    //   0x0166f7b0 (7B) : imul eax, r8d, 0x4ad685b3
    //   0x0166f7bd (41B): sub ecx, eax ... imul ecx, eax, 0x92d68ca2
    //   0x0166f7f0 (11B): mov edi, ecx; shr edi, 8; xor edi, ecx; btr edi, 0x1f
    uint8_t p1[7]  = {};
    uint8_t p2[41] = {};
    uint8_t p3[11] = {};
    const bool ok1 = read_pe_rva_bytes(g_v314_exe_path.c_str(), 0x0166f7b0u, p1, sizeof(p1));
    const bool ok2 = read_pe_rva_bytes(g_v314_exe_path.c_str(), 0x0166f7bdu, p2, sizeof(p2));
    const bool ok3 = read_pe_rva_bytes(g_v314_exe_path.c_str(), 0x0166f7f0u, p3, sizeof(p3));
    check(ok1 && ok2 && ok3, "Loaded real v3.14 CRandom hash kernel bytes");

    if (ok1 && ok2 && ok3) {
        // Wrapper: uint32_t __fastcall real_crandom(uint32_t seed [ecx], uint32_t counter [edx])
        size_t p = 0;
        exec_mem[p++] = 0x57u;                                                 // push rdi
        exec_mem[p++] = 0x41u; exec_mem[p++] = 0x89u; exec_mem[p++] = 0xD0u;   // mov r8d, edx
        std::memcpy(exec_mem + p, p1, sizeof(p1)); p += sizeof(p1);
        std::memcpy(exec_mem + p, p2, sizeof(p2)); p += sizeof(p2);
        std::memcpy(exec_mem + p, p3, sizeof(p3)); p += sizeof(p3);
        exec_mem[p++] = 0x89u; exec_mem[p++] = 0xF8u;                          // mov eax, edi
        exec_mem[p++] = 0x5Fu;                                                 // pop rdi
        exec_mem[p++] = 0xC3u;                                                 // ret
        FlushInstructionCache(GetCurrentProcess(), exec_mem, p);

        using RealRngFn = uint32_t (__fastcall*)(uint32_t seed, uint32_t counter);
        auto real_rng = reinterpret_cast<RealRngFn>(exec_mem);

        const uint32_t edge_seeds[] = { 0u, 1u, 42u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu, 0xDEADBEEFu };
        const uint32_t edge_cnts[]  = { 0u, 1u, 2u, 53679u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFEu, 0xFFFFFFFFu };
        int edge_mm = 0;
        for (uint32_t s : edge_seeds) {
            for (uint32_t c : edge_cnts) {
                if (mts::v314::crandom_eval_exact(s, c) != real_rng(s, c)) ++edge_mm;
            }
        }
        check(edge_mm == 0, "0 edge-case mismatches vs REAL v3.14 CRandom kernel");

        std::mt19937 rng(0x3140FEEDu);
        int rand_mm = 0;
        for (int i = 0; i < 100000; ++i) {
            const uint32_t s = rng();
            const uint32_t c = rng();
            if (mts::v314::crandom_eval_exact(s, c) != real_rng(s, c)) ++rand_mm;
        }
        check(rand_mm == 0, "0 / 100,000 random mismatches vs REAL v3.14 CRandom kernel");
        std::printf("  CRandom(seed=42, cnt=0)=0x%08x, cnt=53679=0x%08x (0/100,056 mismatches)\n",
                    mts::v314::crandom_eval_exact(42u, 0u),
                    mts::v314::crandom_eval_exact(42u, 53679u));
    }

    VirtualFree(exec_mem, 0, MEM_RELEASE);
}

// ============================================================================
// [Test 4] FixedMul / FixedDiv / isqrt64 / ComputeAngleStep Edge-Case Tests
// ============================================================================
int64_t ref_isqrt64_newton(int64_t n) {
    if (n <= 1) return n;
    int64_t x = n / 2;
    for (;;) {
        const int64_t prev = x;
        x = (n / x + x) / 2;
        if (x >= prev) return prev;
    }
}

void test_v314_fixed_math_and_isqrt() {
    std::printf("\n=== [Test 4] FixedMul / FixedDiv / isqrt64 / ComputeAngleStep Edge Cases ===\n");

    // FixedMul
    check(mts::v314::fixed_mul_exact(100000LL, 100000LL) == 100000LL, "1.0 * 1.0 == 1.0");
    check(mts::v314::fixed_mul_exact(-250000LL, 40000LL) == -100000LL, "-2.5 * 0.4 == -1.0");
    check(mts::v314::fixed_mul_exact(0LL, 987654321LL) == 0LL, "0 * x == 0");
    check(mts::v314::fixed_mul_exact(5000000000LL, 200000LL) == 10000000000LL, "overflow split mul positive");
    check(mts::v314::fixed_mul_exact(-5000000000LL, 200000LL) == -10000000000LL, "overflow split mul negative");
    check(mts::v314::fixed_mul_exact(3037000499LL, 3037000499LL) == 92233720309262LL, "boundary 3037000499^2 / 1e5");

    // FixedDiv
    check(mts::v314::fixed_div_exact(100000LL, 0LL) == 0xFFFFFFFFLL, "div by 0 -> 0xFFFFFFFF");
    check(mts::v314::fixed_div_exact(-100000LL, 0LL) == 0xFFFFFFFFLL, "neg div by 0 -> 0xFFFFFFFF");
    check(mts::v314::fixed_div_exact(500000LL, 200000LL) == 250000LL, "5.0 / 2.0 == 2.5");
    check(mts::v314::fixed_div_exact(-500000LL, 200000LL) == -250000LL, "-5.0 / 2.0 == -2.5");
    check(mts::v314::fixed_div_exact(100000000000000LL, 100000LL) == 100000000000000LL, "overflow split div large num");
    check(mts::v314::fixed_div_exact(100000000000000LL, 20000000000LL) == 500000000LL, "overflow split div large den");

    // isqrt64
    int sq_mm = 0;
    for (int64_t n = -10; n <= 100000; ++n) {
        if (mts::v314::isqrt64_exact(n) != ref_isqrt64_newton(n)) ++sq_mm;
    }
    const int64_t roots[] = {
        10000, 100000, 1000000, 10000000, 100000000,
        1000000000LL, 2147483647LL, 3037000498LL, 3037000499LL
    };
    for (int64_t r : roots) {
        const int64_t sq = r * r;
        if (mts::v314::isqrt64_exact(sq - 1) != r - 1) ++sq_mm;
        if (mts::v314::isqrt64_exact(sq)     != r)     ++sq_mm;
        if (sq < INT64_MAX && mts::v314::isqrt64_exact(sq + 1) != r) ++sq_mm;
    }
    if (mts::v314::isqrt64_exact(INT64_MAX) != 3037000499LL) ++sq_mm;
    std::mt19937_64 rng(0x53515254314ULL);
    for (int i = 0; i < 25000; ++i) {
        const int64_t v = static_cast<int64_t>(rng() & 0x3FFFFFFFFFFFFFFFULL);
        if (mts::v314::isqrt64_exact(v) != ref_isqrt64_newton(v)) ++sq_mm;
    }
    check(sq_mm == 0, "isqrt64_exact matches Newton idiv loop on 125k+ cases up to INT64_MAX");

    // ComputeAngleStep
    constexpr int64_t kTwoPi   = 628319LL;
    constexpr int64_t kTurnDiv = 100000LL;
    check(mts::v314::compute_angle_step_exact(100000LL, 100000LL, 50000LL, kTwoPi, kTurnDiv) == 0LL,
          "equal angles -> 0 step");
    check(mts::v314::compute_angle_step_exact(200000LL, 100000LL, 30000LL, kTwoPi, kTurnDiv) == 30000LL,
          "clamped positive turn");
    check(mts::v314::compute_angle_step_exact(100000LL, 200000LL, 30000LL, kTwoPi, kTurnDiv) == -30000LL,
          "clamped negative turn");
    const int64_t wrap_step = mts::v314::compute_angle_step_exact(-300000LL, 300000LL, 50000LL, kTwoPi, kTurnDiv);
    check(wrap_step > 0 && wrap_step <= 28319LL, "angle wrap takes short path across +-pi");
    // Zero turn_divisor -> ratio saturates to 100000 (1.0), so step == clamped diff
    check(mts::v314::compute_angle_step_exact(150000LL, 100000LL, 200000LL, kTwoPi, 0LL) == 50000LL,
          "zero turn_divisor saturates ratio to 1.0");
}

// ============================================================================
// [Test 5] Multi-Thread mimalloc Cross-Heap Safety & Stress Test (v314)
// ============================================================================
static HANDLE g_sim_heap = nullptr;
static volatile uint32_t g_noicf_tag = 0;

static __declspec(noinline) void* __cdecl sim_malloc_base(size_t size) {
    g_noicf_tag = 1;
    if (size > static_cast<size_t>(-0x20)) return nullptr;
    return HeapAlloc(g_sim_heap, 0, size ? size : 1);
}

static __declspec(noinline) void* __cdecl sim_calloc_base(size_t count, size_t size) {
    g_noicf_tag = 2;
    if (count != 0 && (static_cast<size_t>(-0x20) / count) < size) return nullptr;
    const size_t total = count * size;
    return HeapAlloc(g_sim_heap, HEAP_ZERO_MEMORY, total ? total : 1);
}

static __declspec(noinline) void __cdecl sim_free_base_nonnull(void* ptr) {
    g_noicf_tag = 3;
    HeapFree(g_sim_heap, 0, ptr);
}

static __declspec(noinline) void __cdecl sim_free_base(void* ptr) {
    if (!ptr) return;
    sim_free_base_nonnull(ptr);
}

static __declspec(noinline) void* __cdecl sim_realloc_base(void* ptr, size_t new_size) {
    g_noicf_tag = 4;
    if (!ptr) return sim_malloc_base(new_size);
    if (new_size == 0) {
        sim_free_base(ptr);
        return nullptr;
    }
    if (new_size > static_cast<size_t>(-0x20)) return nullptr;
    return HeapReAlloc(g_sim_heap, 0, ptr, new_size);
}

static __declspec(noinline) size_t __cdecl sim_msize_base(void* ptr) {
    g_noicf_tag = 5;
    if (!ptr) return static_cast<size_t>(-1);
    return HeapSize(g_sim_heap, 0, ptr);
}

static __declspec(noinline) void* __cdecl sim_recalloc_base(void* ptr, size_t count, size_t size) {
    if (count != 0 && (static_cast<size_t>(-0x20) / count) < size) return nullptr;
    const size_t old_size = ptr ? sim_msize_base(ptr) : 0;
    const size_t new_size = count * size;
    void* out = sim_realloc_base(ptr, new_size);
    if (out && old_size < new_size) {
        std::memset(static_cast<uint8_t*>(out) + old_size, 0, new_size - old_size);
    }
    return out;
}

static __declspec(noinline) void* __cdecl sim_aligned_malloc(size_t size, size_t alignment) {
    g_noicf_tag = 6;
    if (alignment == 0 || (alignment & (alignment - 1)) != 0) return nullptr;
    const size_t eff   = (alignment < sizeof(void*)) ? sizeof(void*) : alignment;
    const size_t mask  = eff - 1;
    const size_t total = size + sizeof(void*) + mask;
    if (total < size) return nullptr;
    void* raw = sim_malloc_base(total);
    if (!raw) return nullptr;
    const uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw) + sizeof(void*) + mask) & ~mask;
    reinterpret_cast<void**>(aligned)[-1] = raw;
    return reinterpret_cast<void*>(aligned);
}

static __declspec(noinline) void __cdecl sim_aligned_free(void* ptr) {
    g_noicf_tag = 7;
    if (!ptr) return;
    const uintptr_t p = reinterpret_cast<uintptr_t>(ptr) & ~uintptr_t{7};
    void* raw = reinterpret_cast<void**>(p)[-1];
    sim_free_base(raw);
}

uint8_t pattern_byte(uint64_t seed, size_t offset) {
    return static_cast<uint8_t>((seed * 1315423911ULL + offset * 2654435761ULL) ^ (offset >> 3));
}

void fill_pattern(void* p, size_t n, uint64_t seed) {
    auto* b = static_cast<uint8_t*>(p);
    if (n <= 4096) {
        for (size_t i = 0; i < n; ++i) b[i] = pattern_byte(seed, i);
        return;
    }
    for (size_t i = 0; i < 256; ++i) b[i] = pattern_byte(seed, i);
    for (size_t i = n - 256; i < n; ++i) b[i] = pattern_byte(seed, i);
}

bool verify_pattern(const void* p, size_t n, uint64_t seed) {
    const auto* b = static_cast<const uint8_t*>(p);
    if (n <= 4096) {
        for (size_t i = 0; i < n; ++i) {
            if (b[i] != pattern_byte(seed, i)) return false;
        }
        return true;
    }
    for (size_t i = 0; i < 256; ++i) {
        if (b[i] != pattern_byte(seed, i)) return false;
    }
    for (size_t i = n - 256; i < n; ++i) {
        if (b[i] != pattern_byte(seed, i)) return false;
    }
    return true;
}

struct PreHookBlock {
    void*    ptr;
    size_t   size;
    size_t   align;
    uint64_t seed;
};

void test_v314_allocator_cross_heap_mt() {
    std::printf("\n=== [Test 5] Multi-Thread mimalloc Cross-Heap Fallback & Stress (v314) ===\n");

    g_sim_heap = GetProcessHeap();
    check(g_sim_heap != nullptr, "GetProcessHeap() non-null");

    constexpr size_t kPreNormal  = 1000;
    constexpr size_t kPreRealloc = 500;
    constexpr size_t kPreAligned = 500;
    constexpr size_t kPreMT      = 2000;

    std::vector<PreHookBlock> pre_normal, pre_realloc, pre_aligned, pre_mt;
    const size_t align_choices[] = { 8, 16, 32, 64, 128, 256, 4096 };

    for (size_t i = 0; i < kPreNormal; ++i) {
        const size_t sz = 16 + (i * 37) % 4096;
        void* p = (i & 1) ? sim_malloc_base(sz) : sim_calloc_base(1, sz);
        check(p != nullptr && !mi_is_in_heap_region(p), "pre-hook normal Win32 ptr");
        fill_pattern(p, sz, 0x10000ULL + i);
        pre_normal.push_back({ p, sz, 0, 0x10000ULL + i });
    }
    for (size_t i = 0; i < kPreRealloc; ++i) {
        const size_t sz = 32 + (i * 53) % 1024;
        void* p = sim_calloc_base(1, sz);
        check(p != nullptr && !mi_is_in_heap_region(p), "pre-hook realloc Win32 ptr");
        fill_pattern(p, sz, 0x20000ULL + i);
        pre_realloc.push_back({ p, sz, 0, 0x20000ULL + i });
    }
    for (size_t i = 0; i < kPreAligned; ++i) {
        const size_t al = align_choices[i % std::size(align_choices)];
        const size_t sz = 24 + (i * 71) % 2048;
        void* p = sim_aligned_malloc(sz, al);
        check(p != nullptr && (reinterpret_cast<uintptr_t>(p) % al) == 0 && !mi_is_in_heap_region(p),
              "pre-hook aligned Win32 ptr");
        fill_pattern(p, sz, 0x30000ULL + i);
        pre_aligned.push_back({ p, sz, al, 0x30000ULL + i });
    }
    for (size_t i = 0; i < kPreMT; ++i) {
        const bool is_al = (i % 4 == 0);
        const size_t al  = is_al ? align_choices[i % std::size(align_choices)] : 0;
        const size_t sz  = 32 + (i * 29) % 1024;
        void* p = is_al ? sim_aligned_malloc(sz, al) : sim_malloc_base(sz);
        check(p != nullptr && !mi_is_in_heap_region(p), "pre-hook MT Win32 ptr");
        fill_pattern(p, sz, 0x40000ULL + i);
        pre_mt.push_back({ p, sz, al, 0x40000ULL + i });
    }

    const uintptr_t near_base = reinterpret_cast<uintptr_t>(&sim_malloc_base);
    check(mts::hook_engine_init(near_base), "hook_engine_init succeeded");
    mts::mts_set_hook_logger(&test_logf);

    mts::v314::AllocatorCustomTargets targets{};
    targets.free_base_nonnull = reinterpret_cast<uintptr_t>(&sim_free_base_nonnull);
    targets.realloc_base      = reinterpret_cast<uintptr_t>(&sim_realloc_base);
    targets.msize_base        = reinterpret_cast<uintptr_t>(&sim_msize_base);
    targets.malloc_base       = reinterpret_cast<uintptr_t>(&sim_malloc_base);
    targets.calloc_base       = reinterpret_cast<uintptr_t>(&sim_calloc_base);
    targets.aligned_free      = reinterpret_cast<uintptr_t>(&sim_aligned_free);
    targets.aligned_malloc    = reinterpret_cast<uintptr_t>(&sim_aligned_malloc);

    mts::OptModuleResult init_res = mts::v314::init_opt_allocator_for_test(targets, 2000, &test_logf);
    check(init_res.enabled && init_res.installed && init_res.hooks_ok == 7 && init_res.hooks_failed == 0,
          "init_opt_allocator_for_test 7/7 hooks installed (%s)", init_res.summary);

    // Pre-hook normal fallback
    int pre_norm_ok = 0;
    for (const auto& b : pre_normal) {
        if (verify_pattern(b.ptr, b.size, b.seed) && sim_msize_base(b.ptr) >= b.size) ++pre_norm_ok;
        sim_free_base(b.ptr);
    }
    check(pre_norm_ok == static_cast<int>(kPreNormal), "pre-hook normal msize+free fallback (%d/%zu)", pre_norm_ok, kPreNormal);

    // Pre-hook realloc / _recalloc fallback
    int pre_re_ok = 0;
    for (size_t i = 0; i < pre_realloc.size(); ++i) {
        const auto& b = pre_realloc[i];
        const size_t grown = b.size + 512;
        void* p2 = (i & 1) ? sim_realloc_base(b.ptr, grown) : sim_recalloc_base(b.ptr, 1, grown);
        bool ok = p2 && !mi_is_in_heap_region(p2) && verify_pattern(p2, b.size, b.seed);
        if (ok && !(i & 1)) {
            const auto* bytes = static_cast<const uint8_t*>(p2);
            for (size_t k = b.size; k < grown; ++k) {
                if (bytes[k] != 0) { ok = false; break; }
            }
        }
        const size_t shrunk = (b.size > 16) ? 16 : b.size;
        void* p3 = p2 ? sim_realloc_base(p2, shrunk) : nullptr;
        ok = ok && p3 && verify_pattern(p3, shrunk, b.seed);
        if (p3) {
            if (i % 2 == 0) ok = ok && (sim_realloc_base(p3, 0) == nullptr);
            else sim_free_base(p3);
        }
        if (ok) ++pre_re_ok;
    }
    check(pre_re_ok == static_cast<int>(kPreRealloc), "pre-hook realloc/_recalloc fallback (%d/%zu)", pre_re_ok, kPreRealloc);

    // Pre-hook aligned fallback
    int pre_al_ok = 0;
    for (const auto& b : pre_aligned) {
        if (verify_pattern(b.ptr, b.size, b.seed)) ++pre_al_ok;
        sim_aligned_free(b.ptr);
    }
    check(pre_al_ok == static_cast<int>(kPreAligned), "pre-hook aligned_free fallback (%d/%zu)", pre_al_ok, kPreAligned);

    // Post-hook edge cases + GetLastError preservation
    sim_free_base(nullptr);
    sim_aligned_free(nullptr);
    check(sim_msize_base(nullptr) == static_cast<size_t>(-1), "_msize(null) == -1");
    check(sim_malloc_base(static_cast<size_t>(-1)) == nullptr, "malloc(SIZE_MAX) == nullptr");
    check(sim_malloc_base(static_cast<size_t>(-16)) == nullptr, "malloc(-16) == nullptr");
    check(sim_calloc_base(static_cast<size_t>(-1) / 2, 4) == nullptr, "calloc overflow == nullptr");
    check(sim_aligned_malloc(64, 0) == nullptr, "_aligned_malloc(64, 0) == nullptr");
    check(sim_aligned_malloc(64, 3) == nullptr, "_aligned_malloc(64, 3) == nullptr");

    void* lp = sim_malloc_base(0x170);
    check(lp != nullptr && mi_is_in_heap_region(lp), "post-hook alloc in mimalloc region");
    SetLastError(0x0000BEEFu);
    sim_free_base(lp);
    check(GetLastError() == 0x0000BEEFu, "free preserves GetLastError()");

    // 8-thread stress test with cross-thread frees + concurrent pre-hook Win32 frees
    constexpr int    kThreads      = 8;
    constexpr size_t kOpsPerThread = 100'000;
    constexpr size_t kLiveWindow   = 64;

    struct HandoffItem {
        void*    ptr;
        size_t   size;
        uint64_t seed;
        bool     aligned;
    };

    std::vector<HandoffItem> inboxes[kThreads];
    std::mutex inbox_mtx[kThreads];
    std::atomic<size_t> pre_mt_cursor{0};
    std::atomic<uint64_t> total_ops{0};
    std::atomic<uint64_t> cross_frees{0};
    std::atomic<int> thread_errors{0};

    auto worker = [&](int tid) {
        uint64_t rng = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(tid + 1) * 0xBF58476D1CE4E5B9ULL);
        auto next_u64 = [&]() -> uint64_t {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            return rng * 2685821657736338717ULL;
        };
        static constexpr size_t kSizes[] = { 24, 32, 48, 64, 96, 128, 0x170, 512, 1024, 2048, 4096 };
        HandoffItem live[kLiveWindow] = {};
        std::vector<HandoffItem> outgoing, incoming;
        outgoing.reserve(64);
        incoming.reserve(64);
        const int peer = (tid + 1) % kThreads;
        uint64_t local_ops = 0;

        for (size_t iter = 0; iter < kOpsPerThread; ++iter) {
            if ((iter & 255) == 0) {
                const size_t idx = pre_mt_cursor.fetch_add(1, std::memory_order_relaxed);
                if (idx < pre_mt.size()) {
                    const auto& b = pre_mt[idx];
                    if (!verify_pattern(b.ptr, b.size, b.seed)) thread_errors.fetch_add(1);
                    if (b.align > 0) sim_aligned_free(b.ptr);
                    else sim_free_base(b.ptr);
                    ++local_ops;
                }
            }
            const size_t slot = iter & (kLiveWindow - 1);
            if (live[slot].ptr != nullptr) {
                if (!verify_pattern(live[slot].ptr, live[slot].size, live[slot].seed)) thread_errors.fetch_add(1);
                if ((iter & 7) == 0) {
                    outgoing.push_back(live[slot]);
                } else if (live[slot].aligned) {
                    sim_aligned_free(live[slot].ptr);
                } else if ((iter & 15) == 1) {
                    const size_t new_sz = kSizes[next_u64() % std::size(kSizes)];
                    const size_t chk_sz = (new_sz < live[slot].size) ? new_sz : live[slot].size;
                    void* np = sim_realloc_base(live[slot].ptr, new_sz);
                    if (!np || !mi_is_in_heap_region(np) || !verify_pattern(np, chk_sz, live[slot].seed)) {
                        thread_errors.fetch_add(1);
                    }
                    if (np) sim_free_base(np);
                } else {
                    sim_free_base(live[slot].ptr);
                }
                live[slot] = {};
            }

            const uint64_t r  = next_u64();
            const size_t   sz = kSizes[r % std::size(kSizes)];
            const uint64_t sd = (static_cast<uint64_t>(tid) << 48) ^ iter ^ 0x5A5A5A5AULL;
            void* p = nullptr;
            bool is_al = false;
            const unsigned mode = static_cast<unsigned>((r >> 16) & 15);
            if (mode == 0) {
                is_al = true;
                const size_t al = (r & 0x100) ? 64 : 32;
                p = sim_aligned_malloc(sz, al);
                if (!p || (reinterpret_cast<uintptr_t>(p) % al) != 0) thread_errors.fetch_add(1);
            } else if (mode == 1) {
                p = sim_calloc_base(1, sz);
                if (!p || static_cast<uint8_t*>(p)[0] != 0 || static_cast<uint8_t*>(p)[sz - 1] != 0) {
                    thread_errors.fetch_add(1);
                }
            } else {
                p = sim_malloc_base(sz);
            }
            if (!p || !mi_is_in_heap_region(p)) {
                thread_errors.fetch_add(1);
            } else {
                fill_pattern(p, sz, sd);
                live[slot] = { p, sz, sd, is_al };
            }
            ++local_ops;

            if (outgoing.size() >= 32) {
                {
                    std::lock_guard<std::mutex> lk(inbox_mtx[peer]);
                    inboxes[peer].insert(inboxes[peer].end(), outgoing.begin(), outgoing.end());
                }
                outgoing.clear();
                {
                    std::lock_guard<std::mutex> lk(inbox_mtx[tid]);
                    incoming.swap(inboxes[tid]);
                }
                for (const auto& item : incoming) {
                    if (!verify_pattern(item.ptr, item.size, item.seed)) thread_errors.fetch_add(1);
                    if (item.aligned) sim_aligned_free(item.ptr);
                    else sim_free_base(item.ptr);
                    cross_frees.fetch_add(1, std::memory_order_relaxed);
                }
                incoming.clear();
            }
        }

        for (size_t s = 0; s < kLiveWindow; ++s) {
            if (live[s].ptr) {
                if (!verify_pattern(live[s].ptr, live[s].size, live[s].seed)) thread_errors.fetch_add(1);
                if (live[s].aligned) sim_aligned_free(live[s].ptr);
                else sim_free_base(live[s].ptr);
            }
        }
        if (!outgoing.empty()) {
            std::lock_guard<std::mutex> lk(inbox_mtx[peer]);
            inboxes[peer].insert(inboxes[peer].end(), outgoing.begin(), outgoing.end());
        }
        total_ops.fetch_add(local_ops, std::memory_order_relaxed);
    };

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) threads.emplace_back(worker, t);
    for (auto& th : threads) th.join();

    for (int t = 0; t < kThreads; ++t) {
        for (const auto& item : inboxes[t]) {
            if (!verify_pattern(item.ptr, item.size, item.seed)) thread_errors.fetch_add(1);
            if (item.aligned) sim_aligned_free(item.ptr);
            else sim_free_base(item.ptr);
            cross_frees.fetch_add(1, std::memory_order_relaxed);
        }
        inboxes[t].clear();
    }
    for (size_t idx = pre_mt_cursor.load(); idx < pre_mt.size(); ++idx) {
        const auto& b = pre_mt[idx];
        if (!verify_pattern(b.ptr, b.size, b.seed)) thread_errors.fetch_add(1);
        if (b.align > 0) sim_aligned_free(b.ptr);
        else sim_free_base(b.ptr);
    }

    check(thread_errors.load() == 0, "8-thread cross-heap stress 0 errors (%llu ops, %llu cross-thread frees)",
          static_cast<unsigned long long>(total_ops.load()),
          static_cast<unsigned long long>(cross_frees.load()));

    const auto st = mts::v314::get_opt_allocator_stats();
    check(st.fallback_frees >= kPreNormal + kPreRealloc, "fallback_frees >= %zu", kPreNormal + kPreRealloc);
    check(st.fallback_reallocs >= kPreRealloc * 2, "fallback_reallocs >= %zu", kPreRealloc * 2);
    check(st.fallback_aligned_frees >= kPreAligned, "fallback_aligned_frees >= %zu", kPreAligned);

    char jbuf[1024] = {};
    size_t jpos = 0;
    mts::v314::append_opt_allocator_json(jbuf, sizeof(jbuf), &jpos);
    check(std::strstr(jbuf, "\"enabled\": true") != nullptr, "Allocator enabled JSON");
    check(std::strstr(jbuf, "\"hooks_installed\": 7") != nullptr, "Allocator JSON hooks_installed:7");

    mts::v314::shutdown_opt_allocator(false);
    mts::mts_uninstall_all_detours();
    mts::v314::reset_opt_allocator_for_test();

    // Test safe abort on signature mismatch (plus MTS_MIMALLOC_PURGE_DELAY_MS env parsing)
    SetEnvironmentVariableW(L"MTS_ALLOC_PURGE_DELAY", nullptr);
    SetEnvironmentVariableW(L"MTS_MIMALLOC_PURGE_DELAY_MS", L"1500");
    SetEnvironmentVariableW(L"MTS_OPT_ALLOCATOR", L"1");
    mts::MtContext mismatch_ctx{};
    mismatch_ctx.exe_base       = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    mismatch_ctx.physical_cores = 8;
    const auto ar_mm = mts::v314::init_opt_allocator(mismatch_ctx);
    check(ar_mm.enabled && !ar_mm.installed && ar_mm.hooks_ok == 0 && ar_mm.hooks_failed == 1,
          "Allocator safely aborts before hooking producers on non-Stellaris signature mismatch (%s)", ar_mm.summary);
    check(mts::v314::get_opt_allocator_stats().purge_delay_ms == 1500,
          "MTS_MIMALLOC_PURGE_DELAY_MS=1500 honored when MTS_ALLOC_PURGE_DELAY unset");
    mts::v314::shutdown_opt_allocator(false);
    mts::v314::reset_opt_allocator_for_test();
    SetEnvironmentVariableW(L"MTS_MIMALLOC_PURGE_DELAY_MS", nullptr);

    // Test disabled contracts for both modules
    SetEnvironmentVariableW(L"MTS_OPT_ALLOCATOR", L"0");
    SetEnvironmentVariableW(L"MTS_OPT_MICRO", L"0");
    SetEnvironmentVariableW(L"MTS_OPT_S4_MICRO", L"0");
    mts::MtContext ctx{};
    ctx.exe_base       = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    ctx.physical_cores = 8;

    const auto ar_off = mts::v314::init_opt_allocator(ctx);
    const auto fr_off = mts::v314::init_opt_fastmath(ctx);
    check(!ar_off.enabled && !ar_off.installed && ar_off.hooks_ok == 0, "Allocator disabled mode");
    check(!fr_off.enabled && !fr_off.installed && fr_off.hooks_ok == 0, "FastMath disabled mode");

    char off1[128] = {}, off2[128] = {};
    size_t p1 = 0, p2 = 0;
    mts::v314::append_opt_allocator_json(off1, sizeof(off1), &p1);
    mts::v314::append_opt_fastmath_json(off2, sizeof(off2), &p2);
    check(std::strcmp(off1, "{\"enabled\": false}") == 0, "Allocator disabled JSON");
    check(std::strcmp(off2, "{\"enabled\": false}") == 0, "FastMath disabled JSON");

    mts::v314::shutdown_opt_allocator(false);
    mts::v314::shutdown_opt_fastmath(false);
}

// ============================================================================
// [Test 6] Live End-to-End opt_v314_fastmath (Trig Detours + S4M4 ShipPar)
// ============================================================================
namespace mock_fm {

static uint8_t                  g_dbg_tracker[0x40] = {};
static std::atomic<uint32_t>    g_fallback_calls{0};
static std::atomic<uint32_t>    g_dbg_log_calls{0};
static uint32_t                 g_seed_ref    = 0x13579BDFu;
static uint32_t                 g_counter_ref = 1000u;
static constexpr int32_t        kNumShips     = 600;
static std::atomic<uint32_t>    g_ship_seen[kNumShips];
static std::atomic<uint32_t>    g_ship_rng[kNumShips];

static void* __fastcall mock_get_dbg_tracker() {
    return g_dbg_tracker;
}
static void __fastcall mock_flush_dbg_tracker(void* /*tracker*/) {}
static void __fastcall mock_dbg_tracker_log(const char* /*file*/, int32_t line, const char* /*fmt*/,
                                            int32_t count, uint32_t /*last_val*/) {
    if (line == 0xd3f && count == kNumShips) {
        g_dbg_log_calls.fetch_add(1, std::memory_order_relaxed);
    }
}
static void __fastcall mock_crandom_gen_batch(const char* /*file*/, int32_t /*line*/, uint32_t* out, uint32_t count) {
    for (uint32_t k = 0; k < count; ++k) {
        out[k] = mts::v314::crandom_eval_exact(g_seed_ref, g_counter_ref++);
    }
}
static void __fastcall mock_ship_par_body(uint8_t* ship, uint32_t rng) {
    const uint32_t idx = *reinterpret_cast<const uint32_t*>(ship + 0x00);
    if (idx < static_cast<uint32_t>(kNumShips)) {
        g_ship_seen[idx].fetch_add(1, std::memory_order_relaxed);
        g_ship_rng[idx].store(rng, std::memory_order_relaxed);
    }
}
static void __fastcall mock_update_ship_par_fallback(void* /*gs*/, int32_t /*chunks*/) {
    g_fallback_calls.fetch_add(1, std::memory_order_relaxed);
}

static std::vector<int32_t> g_mock_sin_lut;

static int64_t* __fastcall mock_sin_quarter_ref(int64_t* out, const int64_t* in) {
    *out = mts::v314::sin_quarter_taylor_exact(*in);
    return out;
}
static int64_t* __fastcall mock_sin_ref(const int64_t* in, int64_t* out) {
    *out = mts::v314::fixed_sin_lut(*in, g_mock_sin_lut.data());
    return out;
}
static int64_t* __fastcall mock_cos_ref(const int64_t* in, int64_t* out) {
    *out = mts::v314::fixed_cos_lut(*in, g_mock_sin_lut.data());
    return out;
}

static void write_abs_jmp14(uint8_t* dst, void* target) {
    dst[0] = 0xFFu;
    dst[1] = 0x25u;
    std::memset(dst + 2, 0, 4);
    const uintptr_t addr = reinterpret_cast<uintptr_t>(target);
    std::memcpy(dst + 6, &addr, sizeof(addr));
}

} // namespace mock_fm

void test_v314_fastmath_live_e2e() {
    std::printf("\n=== [Test 6] Live End-to-End opt_v314_fastmath (4 Detours + 8T ShipPar + Verify) ===\n");

    uint8_t* mock_exe = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x03020000u, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_exe != nullptr, "VirtualAlloc MEM_RESERVE mock_exe");
    if (!mock_exe) return;

    auto commit_rva = [&](uint32_t rva, size_t size, DWORD prot) -> bool {
        return VirtualAlloc(mock_exe + rva, size, MEM_COMMIT, prot) != nullptr;
    };

    bool mem_ok = true;
    mem_ok = mem_ok && commit_rva(0x01776000u, 0x8000u, PAGE_EXECUTE_READWRITE); // DebugTracker (0x017768c0..7470) + Sin/Cos (0x0177cc60..ceeb)
    mem_ok = mem_ok && commit_rva(0x00166000u, 0x2000u, PAGE_EXECUTE_READWRITE); // UpdateShipParallel
    mem_ok = mem_ok && commit_rva(0x00a5b000u, 0x2000u, PAGE_EXECUTE_READWRITE); // CShip::MicroUpdateParallel
    mem_ok = mem_ok && commit_rva(0x0166f000u, 0x1000u, PAGE_EXECUTE_READWRITE); // CRandom::GenerateBatch
    mem_ok = mem_ok && commit_rva(0x01e90000u, 0x2000u, PAGE_READWRITE);         // Log strings
    mem_ok = mem_ok && commit_rva(0x02284000u, 0x1000u, PAGE_READWRITE);         // kStaticShipPtrArr, kSingleThreadFlagGlobal
    mem_ok = mem_ok && commit_rva(0x0228f000u, 0x1000u, PAGE_READWRITE);         // kInParallelFlagGlobal
    mem_ok = mem_ok && commit_rva(0x02af2000u, 0x1000u, PAGE_READWRITE);         // kNullFleetPtr
    mem_ok = mem_ok && commit_rva(0x02b0c000u, 0x1000u, PAGE_READWRITE);         // kRngCounterGlobal, kRngSeedGlobal
    mem_ok = mem_ok && commit_rva(0x02c11000u, 0x1000u, PAGE_READWRITE);         // kFleetPoolPtr
    mem_ok = mem_ok && commit_rva(0x02c17000u, 0x1000u, PAGE_READWRITE);         // kRngCounterShadowGlobal, kRecordRngHistoryGlobal
    check(mem_ok, "Committed sparse mock PE pages");
    if (!mem_ok) {
        VirtualFree(mock_exe, 0, MEM_RELEASE);
        return;
    }

    if (!g_v314_exe_path.empty()) {
        // Copy real v3.14 Sin_QuarterTurn/Sin/Cos PIC block for live VERIFY=1 cross-check
        const bool trig_loaded = read_pe_rva_bytes(
            g_v314_exe_path.c_str(), 0x0177cc60u, mock_exe + 0x0177cc60u, 0x28bu);
        check(trig_loaded, "Copied real v3.14 trig block into mock_exe");
    } else {
        // Headless CI fallback: populate exact 12B v3.14 prologues + clean stack undo -> C++ reference stubs
        mock_fm::g_mock_sin_lut.assign(mts::v314::kSinLutSize, 0);
        mts::v314::build_sin_quarter_lut(mock_fm::g_mock_sin_lut.data());

        static constexpr uint8_t kQSinPrologue[15] = {
            0x48,0x89,0x5c,0x24,0x08, 0x48,0x89,0x6c,0x24,0x10, 0x48,0x89,0x74,0x24,0x18
        };
        static constexpr uint8_t kSinCosPrologue[13] = {
            0x48,0x89,0x5c,0x24,0x10, 0x57, 0x48,0x83,0xec,0x20, 0x4c,0x8b,0xc2
        };
        static constexpr uint8_t kSinCosUndo[5] = {
            0x48,0x83,0xc4,0x20, 0x5f
        };

        uint8_t* p_qsin = mock_exe + mts::v314::fastmath_rva::kSinQuarterTurn;
        std::memcpy(p_qsin, kQSinPrologue, sizeof(kQSinPrologue));
        mock_fm::write_abs_jmp14(p_qsin + sizeof(kQSinPrologue), reinterpret_cast<void*>(&mock_fm::mock_sin_quarter_ref));

        uint8_t* p_sin = mock_exe + mts::v314::fastmath_rva::kSin;
        std::memcpy(p_sin, kSinCosPrologue, sizeof(kSinCosPrologue));
        std::memcpy(p_sin + sizeof(kSinCosPrologue), kSinCosUndo, sizeof(kSinCosUndo));
        mock_fm::write_abs_jmp14(p_sin + sizeof(kSinCosPrologue) + sizeof(kSinCosUndo),
                                 reinterpret_cast<void*>(&mock_fm::mock_sin_ref));

        uint8_t* p_cos = mock_exe + mts::v314::fastmath_rva::kCos;
        std::memcpy(p_cos, kSinCosPrologue, sizeof(kSinCosPrologue));
        std::memcpy(p_cos + sizeof(kSinCosPrologue), kSinCosUndo, sizeof(kSinCosUndo));
        mock_fm::write_abs_jmp14(p_cos + sizeof(kSinCosPrologue) + sizeof(kSinCosUndo),
                                 reinterpret_cast<void*>(&mock_fm::mock_cos_ref));
    }

    // Write exact 13B UpdateShipParallel prologue (12B sig + 0x56 finishing `push r14`) + pop6 + jmp fallback
    static constexpr uint8_t kUspPrologue[13] = {
        0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56
    };
    static constexpr uint8_t kPop6[8] = {
        0x41, 0x5e, 0x41, 0x5c, 0x5f, 0x5e, 0x5b, 0x5d
    };
    uint8_t* usp = mock_exe + mts::v314::fastmath_rva::kUpdateShipParallel;
    std::memcpy(usp, kUspPrologue, sizeof(kUspPrologue));
    std::memcpy(usp + 13, kPop6, sizeof(kPop6));
    mock_fm::write_abs_jmp14(usp + 21, reinterpret_cast<void*>(&mock_fm::mock_update_ship_par_fallback));

    mock_fm::write_abs_jmp14(mock_exe + mts::v314::fastmath_rva::kShipMicroParallelBody,
                             reinterpret_cast<void*>(&mock_fm::mock_ship_par_body));
    mock_fm::write_abs_jmp14(mock_exe + mts::v314::fastmath_rva::kGetDebugTracker,
                             reinterpret_cast<void*>(&mock_fm::mock_get_dbg_tracker));
    mock_fm::write_abs_jmp14(mock_exe + mts::v314::fastmath_rva::kFlushDebugTracker,
                             reinterpret_cast<void*>(&mock_fm::mock_flush_dbg_tracker));
    mock_fm::write_abs_jmp14(mock_exe + mts::v314::fastmath_rva::kDbgTrackerLog,
                             reinterpret_cast<void*>(&mock_fm::mock_dbg_tracker_log));
    mock_fm::write_abs_jmp14(mock_exe + mts::v314::fastmath_rva::kCRandomGenerateBatch,
                             reinterpret_cast<void*>(&mock_fm::mock_crandom_gen_batch));
    FlushInstructionCache(GetCurrentProcess(), mock_exe, 0x03020000u);

    // Build mock CFleet pool + CShip array (600 ships: 150 in combat, 450 non-combat)
    constexpr size_t kNumFleets = 20;
    std::vector<std::vector<uint8_t>> fleets(kNumFleets, std::vector<uint8_t>(0x710u, 0u));
    std::vector<uint8_t> null_fleet(0x710u, 0u);
    std::vector<uint8_t> combat_target_fleet(0x250u, 0u);
    *reinterpret_cast<int32_t*>(combat_target_fleet.data() + 0x234) = 10;
    null_fleet[0] = 0;

    std::vector<const uint8_t*> pool_slots(kNumFleets * 2u, nullptr);
    for (size_t f = 0; f < kNumFleets; ++f) {
        const uint32_t handle = static_cast<uint32_t>(f) | 0x01000000u;
        *reinterpret_cast<uint32_t*>(fleets[f].data() + 0x20) = handle;
        if (f < 5u) {
            // In-combat fleet
            *reinterpret_cast<const uint8_t**>(fleets[f].data() + 0x6f8) = combat_target_fleet.data();
            *reinterpret_cast<int32_t*>(fleets[f].data() + 0x684) = 5;
        } else {
            // Non-combat fleet
            *reinterpret_cast<const uint8_t**>(fleets[f].data() + 0x6f8) = null_fleet.data();
            *reinterpret_cast<int32_t*>(fleets[f].data() + 0x684) = 0;
        }
        pool_slots[f * 2u + 1u] = fleets[f].data();
    }
    uint8_t fleet_pool[0x30] = {};
    *reinterpret_cast<const uint8_t***>(fleet_pool + 0x18) = pool_slots.data();
    *reinterpret_cast<uint32_t*>(fleet_pool + 0x20)      = static_cast<uint32_t>(kNumFleets);

    std::vector<std::vector<uint8_t>> ships(mock_fm::kNumShips, std::vector<uint8_t>(0x100u, 0u));
    std::vector<uint8_t*> ship_ptrs(mock_fm::kNumShips, nullptr);
    for (int32_t i = 0; i < mock_fm::kNumShips; ++i) {
        *reinterpret_cast<uint32_t*>(ships[i].data() + 0x00) = static_cast<uint32_t>(i);
        const uint32_t fidx = static_cast<uint32_t>(i) % static_cast<uint32_t>(kNumFleets);
        *reinterpret_cast<uint32_t*>(ships[i].data() + 0xa8) = fidx | 0x01000000u;
        ship_ptrs[i] = ships[i].data();
        mock_fm::g_ship_seen[i].store(0, std::memory_order_relaxed);
        mock_fm::g_ship_rng[i].store(0, std::memory_order_relaxed);
    }

    *reinterpret_cast<uint8_t**>(mock_exe + mts::v314::fastmath_rva::kFleetPoolPtr) = fleet_pool;
    *reinterpret_cast<uint8_t**>(mock_exe + mts::v314::fastmath_rva::kNullFleetPtr) = null_fleet.data();
    *reinterpret_cast<uint8_t***>(mock_exe + mts::v314::fastmath_rva::kStaticShipPtrArr + 0x08) = ship_ptrs.data();
    *reinterpret_cast<int32_t*>(mock_exe + mts::v314::fastmath_rva::kStaticShipPtrArr + 0x14)   = mock_fm::kNumShips;
    *reinterpret_cast<int32_t*>(mock_exe + mts::v314::fastmath_rva::kSingleThreadFlagGlobal)    = -1;
    *reinterpret_cast<uint32_t*>(mock_exe + mts::v314::fastmath_rva::kRngCounterGlobal)         = mock_fm::g_counter_ref;
    *reinterpret_cast<uint32_t*>(mock_exe + mts::v314::fastmath_rva::kRngSeedGlobal)            = mock_fm::g_seed_ref;
    *reinterpret_cast<uint32_t*>(mock_exe + mts::v314::fastmath_rva::kRngCounterShadowGlobal)   = mock_fm::g_counter_ref;
    *reinterpret_cast<uint8_t*>(mock_exe + mts::v314::fastmath_rva::kRecordRngHistoryGlobal)    = 0;
    *reinterpret_cast<uint32_t*>(mock_fm::g_dbg_tracker + 0x38)                                 = 1u;

    check(mts::hook_engine_init(reinterpret_cast<uintptr_t>(mock_exe)), "hook_engine_init near mock_exe");
    SetEnvironmentVariableW(L"MTS_OPT_MICRO", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S4_MICRO", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_MICRO_MOVE", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S4_MICRO_SHIPPAR", L"1");
    SetEnvironmentVariableW(L"MTS_S4_MICRO_VERIFY", L"1");
    SetEnvironmentVariableW(L"MTS_S4_MICRO_THREADS", L"4");

    mts::MtContext ctx{};
    ctx.exe_base       = reinterpret_cast<uintptr_t>(mock_exe);
    ctx.physical_cores = 8;
    const auto res = mts::v314::init_opt_fastmath(ctx);
    check(res.enabled && res.installed && res.hooks_ok == 4 && res.hooks_failed == 0,
          "init_opt_fastmath installed 4/4 hooks (%s)", res.summary);

    // Call detoured trig functions live
    using QSinFn   = int64_t* (__fastcall*)(int64_t*, const int64_t*);
    using SinCosFn = int64_t* (__fastcall*)(const int64_t*, int64_t*);
    auto fn_qsin = reinterpret_cast<QSinFn>(mock_exe + mts::v314::fastmath_rva::kSinQuarterTurn);
    auto fn_sin  = reinterpret_cast<SinCosFn>(mock_exe + mts::v314::fastmath_rva::kSin);
    auto fn_cos  = reinterpret_cast<SinCosFn>(mock_exe + mts::v314::fastmath_rva::kCos);
    int64_t in_q = 78540LL, out_q = 0, out_s = 0, out_c = 0;
    int64_t in_a = 123456LL;
    check(fn_qsin(&out_q, &in_q) == &out_q && out_q == mts::v314::sin_quarter_taylor_exact(78540LL),
          "Live detoured Sin_QuarterTurn exact");
    check(fn_sin(&in_a, &out_s) == &out_s, "Live detoured Sin returns out*");
    check(fn_cos(&in_a, &out_c) == &out_c, "Live detoured Cos returns out*");

    // Call detoured UpdateShipParallel live
    using UspFn = void (__fastcall*)(void*, int32_t);
    auto fn_usp = reinterpret_cast<UspFn>(mock_exe + mts::v314::fastmath_rva::kUpdateShipParallel);
    fn_usp(nullptr, 8);

    int combat_ok = 0, ooc_ok = 0;
    for (int32_t i = 0; i < mock_fm::kNumShips; ++i) {
        const uint32_t fidx = static_cast<uint32_t>(i) % static_cast<uint32_t>(kNumFleets);
        const uint32_t seen = mock_fm::g_ship_seen[i].load(std::memory_order_relaxed);
        if (fidx < 5u) {
            const uint32_t exp_rng = mts::v314::crandom_eval_exact(mock_fm::g_seed_ref, 1000u + static_cast<uint32_t>(i));
            if (seen == 1u && mock_fm::g_ship_rng[i].load(std::memory_order_relaxed) == exp_rng) ++combat_ok;
        } else {
            if (seen == 0u) ++ooc_ok;
        }
    }
    check(combat_ok == 150 && ooc_ok == 450,
          "Live UpdateShipParallel: 150/150 combat ships ran w/ exact PRNG, 450/450 OOC skipped (got %d, %d)",
          combat_ok, ooc_ok);
    check(*reinterpret_cast<uint32_t*>(mock_exe + mts::v314::fastmath_rva::kRngCounterGlobal) == 1000u + 600u,
          "g_rng_counter advanced O(1) by 600");
    check(*reinterpret_cast<uint32_t*>(mock_exe + mts::v314::fastmath_rva::kRngCounterShadowGlobal) == 1000u + 600u,
          "g_rng_counter_shadow advanced O(1) by 600");
    check(mock_fm::g_dbg_log_calls.load() == 1u, "CPdxDebugTracker::Log called at line 0xd3f");

    // Trigger g_bRecordRandomHistory=1 fallback path
    *reinterpret_cast<uint8_t*>(mock_exe + mts::v314::fastmath_rva::kRecordRngHistoryGlobal) = 1;
    fn_usp(nullptr, 8);
    check(mock_fm::g_fallback_calls.load() == 1u, "g_bRecordRandomHistory=1 triggers orig_update_shippar fallback");

    const auto fms = mts::v314::get_opt_fastmath_stats();
    check(fms.verify_sin_mismatches == 0 && fms.verify_rng_checked == 256 && fms.verify_rng_mismatches == 0,
          "Live shadow verification 0 mismatches (sin_mm=%llu rng_chk=%llu rng_mm=%llu)",
          static_cast<unsigned long long>(fms.verify_sin_mismatches),
          static_cast<unsigned long long>(fms.verify_rng_checked),
          static_cast<unsigned long long>(fms.verify_rng_mismatches));
    check(fms.shippar_ships_combat_ran == 150 && fms.shippar_ships_ooc_skip == 450 && fms.shippar_fallbacks == 1,
          "FastMath stats exact");

    char fjbuf[1024] = {};
    size_t fjpos = 0;
    mts::v314::append_opt_fastmath_json(fjbuf, sizeof(fjbuf), &fjpos);
    std::printf("  FastMath JSON: %s\n", fjbuf);
    check(std::strstr(fjbuf, "\"hooks_ok\": 4") != nullptr, "FastMath JSON hooks_ok:4");

    mts::v314::shutdown_opt_fastmath(false);
    mts::mts_uninstall_all_detours();
    VirtualFree(mock_exe, 0, MEM_RELEASE);

    SetEnvironmentVariableW(L"MTS_OPT_MICRO", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S4_MICRO", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_MICRO_MOVE", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S4_MICRO_SHIPPAR", nullptr);
    SetEnvironmentVariableW(L"MTS_S4_MICRO_VERIFY", nullptr);
    SetEnvironmentVariableW(L"MTS_S4_MICRO_THREADS", nullptr);
}

// ============================================================================
// [Test 7] Issue #13 v3.14 Allocator Partial-Install Rollback & Null/Heap Guards
// ============================================================================
void test_v314_allocator_partial_rollback() {
    std::printf("\n=== [Test 7] v3.14 Allocator Partial-Install Atomic Rollback & Null/Heap Guards ===\n");

    g_sim_heap = GetProcessHeap();
    check(g_sim_heap != nullptr, "GetProcessHeap() non-null");
    check(mts::hook_engine_init(reinterpret_cast<uintptr_t>(&sim_malloc_base)), "hook_engine_init near sim_malloc_base");
    mts::mts_uninstall_all_detours();
    mts::v314::reset_opt_allocator_for_test();

    uint8_t* unhookable_ret = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(unhookable_ret != nullptr, "VirtualAlloc RWX unhookable_ret");
    if (!unhookable_ret) return;
    std::memset(unhookable_ret, 0xC3, 64);
    FlushInstructionCache(GetCurrentProcess(), unhookable_ret, 64);

    const uintptr_t sim_addrs[7] = {
        reinterpret_cast<uintptr_t>(&sim_free_base_nonnull),
        reinterpret_cast<uintptr_t>(&sim_realloc_base),
        reinterpret_cast<uintptr_t>(&sim_msize_base),
        reinterpret_cast<uintptr_t>(&sim_malloc_base),
        reinterpret_cast<uintptr_t>(&sim_calloc_base),
        reinterpret_cast<uintptr_t>(&sim_aligned_free),
        reinterpret_cast<uintptr_t>(&sim_aligned_malloc),
    };
    uint8_t orig_prologues[7][16] = {};
    for (size_t i = 0; i < 7; ++i) {
        std::memcpy(orig_prologues[i], reinterpret_cast<const void*>(sim_addrs[i]), 16);
    }

    constexpr size_t kMsvcMaxReq = static_cast<size_t>(-0x20);
    struct StepFailCase {
        size_t      step_idx;
        const char* label;
    };
    const StepFailCase fail_cases[4] = {
        { 2, "Step 3 (_msize_base)"    },
        { 3, "Step 4 (_malloc_base)"   },
        { 4, "Step 5 (_calloc_base)"   },
        { 6, "Step 7 (_aligned_malloc)"},
    };

    for (const auto& fc : fail_cases) {
        mts::v314::AllocatorCustomTargets t{};
        t.free_base_nonnull = sim_addrs[0];
        t.realloc_base      = sim_addrs[1];
        t.msize_base        = (fc.step_idx == 2) ? reinterpret_cast<uintptr_t>(unhookable_ret) : sim_addrs[2];
        t.malloc_base       = (fc.step_idx == 3) ? reinterpret_cast<uintptr_t>(unhookable_ret) : sim_addrs[3];
        t.calloc_base       = (fc.step_idx == 4) ? reinterpret_cast<uintptr_t>(unhookable_ret) : sim_addrs[4];
        t.aligned_free      = sim_addrs[5];
        t.aligned_malloc    = (fc.step_idx == 6) ? reinterpret_cast<uintptr_t>(unhookable_ret) : sim_addrs[6];

        const mts::OptModuleResult r = mts::v314::init_opt_allocator_for_test(t, 2000, nullptr);
        check(r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 1,
              "v314 %s failure -> installed=false ok=0 fail=1", fc.label);

        bool bytes_restored = true;
        for (size_t i = 0; i < 7; ++i) {
            if (mts::mts_is_target_detoured(sim_addrs[i]) ||
                std::memcmp(reinterpret_cast<const void*>(sim_addrs[i]), orig_prologues[i], 16) != 0) {
                bytes_restored = false;
            }
        }
        check(bytes_restored, "v314 %s failure restored 100%% of .text bytes across all 7 targets", fc.label);

        void* p64 = sim_realloc_base(nullptr, 64);
        check(p64 != nullptr && !mi_is_in_heap_region(p64),
              "v314 %s post-rollback realloc(nullptr, 64) uses native Win32 heap", fc.label);
        if (p64) {
            check(sim_msize_base(p64) >= 64, "v314 %s post-rollback _msize(p64) >= 64", fc.label);
            sim_free_base(p64);
        }
        check(sim_realloc_base(nullptr, kMsvcMaxReq + 16) == nullptr,
              "v314 %s post-rollback over-limit realloc(nullptr, MAXREQ+16) returns nullptr cleanly", fc.label);

        mts::v314::reset_opt_allocator_for_test();
    }
    VirtualFree(unhookable_ret, 0, MEM_RELEASE);

    // Sparse v3.14 PE test for init_opt_allocator: PAGE_NOACCESS / PAGE_GUARD + signature tampering on steps 3,4,5,7
    size_t spec_cnt = 0;
    const auto* specs = mts::v314::get_stellaris_allocator_hook_specs(&spec_cnt);
    uint8_t* mock_pe = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x02000000u, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_pe != nullptr && spec_cnt == 7 && specs != nullptr, "VirtualAlloc MEM_RESERVE v314 mock_pe");
    if (mock_pe && specs) {
        SetEnvironmentVariableW(L"MTS_OPT_ALLOCATOR", L"1");
        SetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", L"0");

        mts::MtContext ctx{};
        ctx.exe_base = reinterpret_cast<uintptr_t>(mock_pe);
        const auto r_unmapped = mts::v314::init_opt_allocator(ctx);
        check(r_unmapped.enabled && !r_unmapped.installed && r_unmapped.hooks_ok == 0,
              "v314 uncommitted PAGE_NOACCESS RVAs safely rejected");

        auto commit_page = [&](uint32_t rva) -> bool {
            const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
            return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_EXECUTE_READWRITE) != nullptr;
        };
        bool pages_ok = commit_page(mts::v314::allocator_rva::kFreeBaseEntry);
        for (size_t i = 0; i < spec_cnt; ++i) {
            pages_ok = pages_ok && commit_page(specs[i].rva);
        }
        check(pages_ok, "Committed sparse v314 mock_pe pages");

        auto populate_vanilla = [&]() {
            static constexpr uint8_t kPrefix[5] = { 0x48, 0x85, 0xc9, 0x74, 0x37 };
            std::memset(mock_pe + mts::v314::allocator_rva::kFreeBaseEntry, 0x90, 64);
            std::memcpy(mock_pe + mts::v314::allocator_rva::kFreeBaseEntry, kPrefix, 5);
            for (size_t i = 0; i < spec_cnt; ++i) {
                std::memset(mock_pe + specs[i].rva, 0x90, 32);
                std::memcpy(mock_pe + specs[i].rva, specs[i].expected_sig, specs[i].sig_len);
            }
            FlushInstructionCache(GetCurrentProcess(), mock_pe, 0x02000000u);
        };

        populate_vanilla();
        check(mts::hook_engine_init(reinterpret_cast<uintptr_t>(mock_pe)), "hook_engine_init near v314 mock_pe");

        // PAGE_GUARD protection check (must NOT trigger guard page violation!)
        {
            DWORD old_prot = 0;
            void* free_page = reinterpret_cast<void*>(
                (reinterpret_cast<uintptr_t>(mock_pe) + mts::v314::allocator_rva::kFreeBaseEntry) & ~uintptr_t{0xFFFu});
            check(VirtualProtect(free_page, 0x1000u, PAGE_EXECUTE_READWRITE | PAGE_GUARD, &old_prot) != 0,
                  "Set PAGE_GUARD on v314 _free_base page");
            const auto r_guard = mts::v314::init_opt_allocator(ctx);
            check(r_guard.enabled && !r_guard.installed && r_guard.hooks_ok == 0,
                  "v314 PAGE_GUARD RVA safely rejected via mts_is_readable_range");
            VirtualProtect(free_page, 0x1000u, PAGE_EXECUTE_READWRITE, &old_prot);
        }

        for (const auto& fc : fail_cases) {
            populate_vanilla();
            uint8_t vanilla_snap[7][24] = {};
            for (size_t i = 0; i < spec_cnt; ++i) {
                std::memcpy(vanilla_snap[i], mock_pe + specs[i].rva, 24);
            }
            mock_pe[specs[fc.step_idx].rva + 2] ^= 0xFFu;
            const uint8_t tampered = mock_pe[specs[fc.step_idx].rva + 2];

            const auto r_t = mts::v314::init_opt_allocator(ctx);
            check(r_t.enabled && !r_t.installed && r_t.hooks_ok == 0 && r_t.hooks_failed == 1,
                  "v314 init_opt_allocator %s sig tamper -> installed=false ok=0 fail=1", fc.label);

            bool snap_ok = true;
            for (size_t i = 0; i < spec_cnt; ++i) {
                if (mts::mts_is_target_detoured(ctx.exe_base + specs[i].rva)) snap_ok = false;
                if (i == fc.step_idx) {
                    if (mock_pe[specs[i].rva + 2] != tampered) snap_ok = false;
                } else if (std::memcmp(mock_pe + specs[i].rva, vanilla_snap[i], 24) != 0) {
                    snap_ok = false;
                }
            }
            check(snap_ok, "v314 init_opt_allocator %s sig tamper rolled back all prior .text detours", fc.label);
            mts::v314::reset_opt_allocator_for_test();
        }

        populate_vanilla();
        const auto r_ok = mts::v314::init_opt_allocator(ctx);
        check(r_ok.enabled && r_ok.installed && r_ok.hooks_ok == 7 && r_ok.hooks_failed == 0,
              "v314 init_opt_allocator intact 7/7 install succeeded (%s)", r_ok.summary);
        mts::v314::shutdown_opt_allocator(false);
        mts::mts_uninstall_all_detours();
        mts::v314::reset_opt_allocator_for_test();

        SetEnvironmentVariableW(L"MTS_OPT_ALLOCATOR", nullptr);
        SetEnvironmentVariableW(L"MTS_LOW_MEM_MODE", nullptr);
        VirtualFree(mock_pe, 0, MEM_RELEASE);
    }
}

} // namespace

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("===================================================================\n");
    std::printf("  Stellaris v3.14 (b9c5) Allocator & FastMath Standalone Test Suite\n");
    std::printf("  Microsoft mimalloc v%d.%d.%d\n",
                mi_version() / 100, (mi_version() % 100) / 10, mi_version() % 10);
    std::printf("===================================================================\n");

    g_v314_exe_path = resolve_v314_stellaris_exe();
    test_v314_pe_and_prologues();
    test_v314_trig_vs_real_exe();
    test_v314_crandom_vs_real_exe();
    test_v314_fixed_math_and_isqrt();
    test_v314_allocator_cross_heap_mt();
    test_v314_fastmath_live_e2e();
    test_v314_allocator_partial_rollback();

    std::printf("\n=== test_v314_alloc_math Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
