#include "test_pal.h"
#include "hook.h"
#include "mt_module.h"
#include "opt_micro.h"

#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#ifdef _WIN32
#include <emmintrin.h>
#endif
#include <fstream>
#include <random>
#include <vector>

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

// Reference vanilla Stellaris Newton-Raphson idiv integer square root (exact match to 0x00dc0901..0x00dc093e)
int64_t vanilla_isqrt64(int64_t n) {
    if (n <= 1) return n;
    int64_t x = n / 2;
    for (;;) {
        int64_t prev = x;
        x = (n / x + x) / 2;
        if (x >= prev) return prev;
    }
}

// Independent reference for 0x01d0cdc0 / 0x01d0ce70 using direct Taylor call
int64_t vanilla_sin(int64_t angle) {
    int64_t r = angle % 0x9965fLL;
    if (r < 0) r += 0x9965fLL;
    bool neg = false;
    if (r > 0x4cb2fLL) {
        r -= 0x4cb2fLL;
        neg = true;
    }
    if (r > 0x26598LL) {
        r = 0x4cb30LL - r;
    }
    int64_t v = mts::sin_quarter_taylor_exact(r);
    return neg ? -v : v;
}

int64_t vanilla_cos(int64_t angle) {
    return vanilla_sin(angle + 0x26598LL);
}

#ifdef _WIN32
bool read_pe_rva_bytes(const char* exe_path, uint32_t rva, uint8_t* out, size_t len);

bool is_v462_stellaris_pe(const char* exe_path) {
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
    constexpr const char* kV462Exe = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    if (is_v462_stellaris_pe(kV462Exe)) return kV462Exe;
    constexpr const char* kDefaultExe = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
    if (is_v462_stellaris_pe(kDefaultExe)) return kDefaultExe;
    return nullptr;
}
#endif // _WIN32

void test_sin_lut() {
    std::printf("[Test 1] Exhaustive Sin_QuarterTurn LUT (157,081 entries) + Sin/Cos parity & speed...\n");
    std::vector<int32_t> lut(mts::kSinLutSize, 0);
    mts::build_sin_quarter_lut(lut.data());

    // Exhaustive check across all 157,081 quarter-turn inputs
    int mismatches = 0;
    for (size_t i = 0; i < mts::kSinLutSize; ++i) {
        const int64_t ref = mts::sin_quarter_taylor_exact(static_cast<int64_t>(i));
        if (static_cast<int64_t>(lut[i]) != ref) {
            ++mismatches;
        }
    }
    check(mismatches == 0, "All 157,081 quarter-turn LUT entries match Taylor exact");
    check(lut[0] == 0, "sin(0) == 0");
    check(lut[157080] == 100451 || lut[157080] == 100452 || lut[157080] == 100453,
          "sin_quarter_taylor(157080) ~= 100452 (3-term Stellaris Taylor)");
    std::printf("  sin_quarter(157080) exact value = %d\n", lut[157080]);

#ifdef _WIN32
    // Execute REAL stellaris.exe machine code for 0x01d0cbf0..0x01d0cf1b (0x32b bytes, 100% PIC, 0 external refs!)
    // and cross-verify EVERY SINGLE ONE of the 157,081 LUT entries + 50,022 full-domain Sin/Cos values!
    uint8_t* real_trig = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(real_trig != nullptr, "VirtualAlloc RWX for real stellaris.exe trig cross-check");
    if (real_trig) {
        const char* kExe = resolve_v462_stellaris_exe();
        if (!kExe) {
            std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live trig PE cross-check\n");
        } else {
            const bool loaded = read_pe_rva_bytes(kExe, 0x01d0cbf0u, real_trig, 0x32bu);
            check(loaded, "Loaded real stellaris.exe bytes 0x01d0cbf0..0x01d0cf1b");
            if (loaded) {
                FlushInstructionCache(GetCurrentProcess(), real_trig, 0x32bu);
                using TrigFn = int64_t* (__fastcall*)(int64_t*, const int64_t*);
                using SinCosFn = int64_t* (__fastcall*)(const int64_t*, int64_t*);
                auto real_qsin = reinterpret_cast<TrigFn>(real_trig + 0x000);
                auto real_sin  = reinterpret_cast<SinCosFn>(real_trig + (0x01d0cdc0u - 0x01d0cbf0u));
                auto real_cos  = reinterpret_cast<SinCosFn>(real_trig + (0x01d0ce70u - 0x01d0cbf0u));

                int real_q_mm = 0;
                for (size_t i = 0; i < mts::kSinLutSize; ++i) {
                    const int64_t in_v = static_cast<int64_t>(i);
                    int64_t out_v = 0;
                    real_qsin(&out_v, &in_v);
                    if (out_v != static_cast<int64_t>(lut[i])) ++real_q_mm;
                }
                check(real_q_mm == 0, "0 / 157,081 mismatches vs REAL stellaris.exe 0x01d0cbf0 machine code!");

                int real_sc_mm = 0;
                std::mt19937_64 r2(0x123456789ABCDEF0ULL);
                for (int i = 0; i < 20000; ++i) {
                    const int64_t a = static_cast<int64_t>(r2() % 4000000ULL) - 2000000LL;
                    int64_t s_real = 0, c_real = 0;
                    real_sin(&a, &s_real);
                    real_cos(&a, &c_real);
                    if (mts::fixed_sin_lut(a, lut.data()) != s_real) ++real_sc_mm;
                    if (mts::fixed_cos_lut(a, lut.data()) != c_real) ++real_sc_mm;
                }
                check(real_sc_mm == 0, "0 / 40,000 Sin/Cos mismatches vs REAL stellaris.exe 0x01d0cdc0 & 0x01d0ce70!");
            }
        }
        VirtualFree(real_trig, 0, MEM_RELEASE);
    }
#endif

    // Verify full-domain Sin & Cos wrapping across multi-turn negative & positive angles + boundaries
    int wrap_mm = 0;
    const int64_t special_angles[] = {
        0, 1, -1, 157079, 157080, 157081, -157080,
        314158, 314159, 314160, 314200, -314159, -314200,
        628318, 628319, 628320, -628319, -628320,
        10000000LL, -10000000LL, 123456789LL, -987654321LL
    };
    for (int64_t a : special_angles) {
        if (mts::fixed_sin_lut(a, lut.data()) != vanilla_sin(a)) ++wrap_mm;
        if (mts::fixed_cos_lut(a, lut.data()) != vanilla_cos(a)) ++wrap_mm;
    }
    std::mt19937_64 rng(0x4D4943524FULL);
    for (int i = 0; i < 50000; ++i) {
        const int64_t a = static_cast<int64_t>(rng() % 4000000ULL) - 2000000LL;
        if (mts::fixed_sin_lut(a, lut.data()) != vanilla_sin(a)) ++wrap_mm;
        if (mts::fixed_cos_lut(a, lut.data()) != vanilla_cos(a)) ++wrap_mm;
    }
    check(wrap_mm == 0, "Sin/Cos LUT matches vanilla across 50,022 full-domain angles");

    // Micro-benchmark LUT vs Taylor loop (2M calls)
    constexpr int kBenchN = 2000000;
    volatile int64_t sink = 0;
    auto t0 = std::chrono::steady_clock::now();
    int64_t acc_van = 0;
    for (int i = 0; i < kBenchN; ++i) {
        acc_van += mts::sin_quarter_taylor_exact(i % 157081);
    }
    auto t1 = std::chrono::steady_clock::now();
    int64_t acc_lut = 0;
    for (int i = 0; i < kBenchN; ++i) {
        acc_lut += lut[static_cast<size_t>(i % 157081)];
    }
    auto t2 = std::chrono::steady_clock::now();
    sink = acc_van ^ acc_lut;
    (void)sink;
    check(acc_van == acc_lut, "Benchmark checksum exact match");
    const double ms_van = std::chrono::duration<double, std::milli>(t1 - t0).count();
    const double ms_lut = std::chrono::duration<double, std::milli>(t2 - t1).count();
    std::printf("  Sin_QuarterTurn 2M calls: vanilla=%.2f ms, LUT=%.2f ms (%.1fx speedup)\n",
                ms_van, ms_lut, ms_van / (ms_lut > 0.001 ? ms_lut : 0.001));
}

void test_isqrt64() {
    std::printf("[Test 2] Exhaustive isqrt64_exact parity vs vanilla Newton-Raphson idiv loop...\n");
    int mm = 0;
    for (int64_t n = -10; n <= 100000; ++n) {
        if (mts::isqrt64_exact(n) != vanilla_isqrt64(n)) ++mm;
    }
    // Check near perfect squares up to max int64 root (3,037,000,499)
    const int64_t roots[] = {
        10000, 100000, 1000000, 10000000, 100000000,
        1000000000LL, 2147483647LL, 3037000498LL, 3037000499LL
    };
    for (int64_t r : roots) {
        const int64_t sq = r * r;
        if (mts::isqrt64_exact(sq - 1) != r - 1) ++mm;
        if (mts::isqrt64_exact(sq)     != r)     ++mm;
        if (sq < INT64_MAX && mts::isqrt64_exact(sq + 1) != r) ++mm;
    }
    if (mts::isqrt64_exact(INT64_MAX) != 3037000499LL) ++mm;

    // 50,000 random values in typical sin^2+cos^2 (~10^10) and 62-bit ranges
    std::mt19937_64 rng(0x53515254ULL);
    for (int i = 0; i < 25000; ++i) {
        const int64_t v1 = static_cast<int64_t>(rng() % 20000000000ULL);
        const int64_t v2 = static_cast<int64_t>(rng() & 0x3FFFFFFFFFFFFFFFULL);
        if (mts::isqrt64_exact(v1) != vanilla_isqrt64(v1)) ++mm;
        if (mts::isqrt64_exact(v2) != vanilla_isqrt64(v2)) ++mm;
    }
    check(mm == 0, "isqrt64_exact matches vanilla Newton loop on all 150k+ edge/random cases");

    // Speed benchmark on typical cos^2+sin^2 (~10^10) values
    constexpr int kBenchN = 500000;
    auto t0 = std::chrono::steady_clock::now();
    int64_t s1 = 0;
    for (int i = 0; i < kBenchN; ++i) {
        s1 += vanilla_isqrt64(10000000000LL + i * 37LL);
    }
    auto t1 = std::chrono::steady_clock::now();
    int64_t s2 = 0;
    for (int i = 0; i < kBenchN; ++i) {
        s2 += mts::isqrt64_exact(10000000000LL + i * 37LL);
    }
    auto t2 = std::chrono::steady_clock::now();
    check(s1 == s2, "isqrt64 benchmark checksum match");
    const double ms_van = std::chrono::duration<double, std::milli>(t1 - t0).count();
    const double ms_opt = std::chrono::duration<double, std::milli>(t2 - t1).count();
    std::printf("  isqrt64 500k calls (~10^10): vanilla idiv=%.2f ms, sqrtsd=%.2f ms (%.1fx speedup)\n",
                ms_van, ms_opt, ms_van / (ms_opt > 0.001 ? ms_opt : 0.001));
}

void test_fixed_math_and_angle_step() {
    std::printf("[Test 3] Fixed-point mul/div overflow splits & compute_angle_step_exact...\n");
    check(mts::fixed_mul_exact(100000, 100000) == 100000, "1.0 * 1.0 == 1.0");
    check(mts::fixed_mul_exact(-250000, 40000) == -100000, "-2.5 * 0.4 == -1.0");
    // Overflow split path: |a| > 0xb504f333 (3,037,000,499)
    check(mts::fixed_mul_exact(5000000000LL, 200000LL) == 10000000000LL, "overflow split mul positive");
    check(mts::fixed_mul_exact(-5000000000LL, 200000LL) == -10000000000LL, "overflow split mul negative");

    check(mts::fixed_div_exact(100000, 0) == 0xFFFFFFFFLL, "div by zero returns 0x00000000FFFFFFFF");
    check(mts::fixed_div_exact(500000, 200000) == 250000, "5.0 / 2.0 == 2.5");
    check(mts::fixed_div_exact(100000000000000LL, 100000LL) == 100000000000000LL, "overflow split div large num");
    check(mts::fixed_div_exact(100000000000000LL, 20000000000LL) == 500000000LL, "overflow split div large den");

    // Angle step tests
    constexpr int64_t kTwoPi = 628318LL;
    constexpr int64_t kTurnDiv = 100000LL;
    check(mts::compute_angle_step_exact(100000, 100000, 50000, kTwoPi, kTurnDiv) == 0, "equal angles -> 0 step");
    check(mts::compute_angle_step_exact(200000, 100000, 30000, kTwoPi, kTurnDiv) == 30000, "clamped positive turn");
    check(mts::compute_angle_step_exact(100000, 200000, 30000, kTwoPi, kTurnDiv) == -30000, "clamped negative turn");
    // Wrap across +pi / -pi boundary: from +300000 to -300000 is +28318 (short way around!)
    const int64_t wrap_step = mts::compute_angle_step_exact(-300000, 300000, 50000, kTwoPi, kTurnDiv);
    check(wrap_step > 0 && wrap_step <= 28318, "angle wrap takes shortest path across +-pi");

#ifdef _WIN32
    // Cross-verify fixed_mul_exact & fixed_div_exact against REAL stellaris.exe 0x003e2220 & 0x003e2390 machine code!
    uint8_t* real_math = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(real_math != nullptr, "VirtualAlloc RWX for real stellaris.exe fixed math cross-check");
    if (real_math) {
        const char* kExe = resolve_v462_stellaris_exe();
        if (!kExe) {
            std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live fixed math PE cross-check\n");
        } else {
            // 0x003e2220..0x003e2562 covers both vec_mul (0x003e2220) and vec_div (0x003e2390), 0x342 bytes, 0 calls, 0 RIP refs!
            const bool ok = read_pe_rva_bytes(kExe, 0x003e2220u, real_math, 0x342u);
            check(ok, "Loaded real stellaris.exe 0x003e2220..0x003e2562");
            if (ok) {
                FlushInstructionCache(GetCurrentProcess(), real_math, 0x342u);
                using VecMulFn = int64_t* (__fastcall*)(const int64_t* v, int64_t* out, const int64_t* s);
                using VecDivFn = void     (__fastcall*)(int64_t* v_inout, const int64_t* d);
                auto real_vmul = reinterpret_cast<VecMulFn>(real_math + 0x000);
                auto real_vdiv = reinterpret_cast<VecDivFn>(real_math + (0x003e2390u - 0x003e2220u));

                int mul_mm = 0;
                int div_mm = 0;
                std::mt19937_64 r3(0xF1C5ED01ULL);
                for (int i = 0; i < 10000; ++i) {
                    int64_t v[2];
                    int64_t s;
                    if (i < 5000) {
                        v[0] = static_cast<int64_t>(r3() % 2000000000ULL) - 1000000000LL;
                        v[1] = static_cast<int64_t>(r3() % 2000000000ULL) - 1000000000LL;
                        s    = static_cast<int64_t>(r3() % 2000000000ULL) - 1000000000LL;
                    } else {
                        // Exercise overflow split branches!
                        v[0] = (static_cast<int64_t>(r3() % 200000000000ULL) - 100000000000LL);
                        v[1] = (static_cast<int64_t>(r3() % 200000000000000ULL) - 100000000000000LL);
                        s    = (i % 7 == 0) ? 0LL : (static_cast<int64_t>(r3() % 50000000000ULL) - 25000000000LL);
                    }
                    int64_t out_m[2] = {};
                    real_vmul(v, out_m, &s);
                    if (mts::fixed_mul_exact(v[0], s) != out_m[0]) ++mul_mm;
                    if (mts::fixed_mul_exact(v[1], s) != out_m[1]) ++mul_mm;

                    int64_t out_d[2] = { v[0], v[1] };
                    real_vdiv(out_d, &s);
                    if (mts::fixed_div_exact(v[0], s) != out_d[0]) ++div_mm;
                    if (mts::fixed_div_exact(v[1], s) != out_d[1]) ++div_mm;
                }
                check(mul_mm == 0, "0 / 20,000 fixed_mul_exact mismatches vs REAL stellaris.exe 0x003e2220!");
                check(div_mm == 0, "0 / 20,000 fixed_div_exact mismatches vs REAL stellaris.exe 0x003e2390!");
            }
        }
        VirtualFree(real_math, 0, MEM_RELEASE);
    }
#endif
}

void test_robin_hood_map_probe() {
    std::printf("[Test 4] FNV-1a & Robin-Hood g_FleetCombatBuffMap probe...\n");
    // Build a mock Robin-Hood map with mask = 127 (128 buckets + max_psl + 1 sentinel)
    constexpr int32_t kMask = 127;
    constexpr uint8_t kMaxPsl = 16;
    constexpr size_t  kTotalBuckets = static_cast<size_t>(kMask + 1 + kMaxPsl + 1);
    std::vector<uint8_t> buckets(kTotalBuckets * 0xC0u, 0);
    // End sentinel at index mask + 1 + max_psl
    buckets[static_cast<size_t>(kMask + 1 + kMaxPsl) * 0xC0u + 0x04u] = 0xFFu;

    uint8_t map_hdr[0x20] = {};
    *reinterpret_cast<uint8_t**>(map_hdr + 0x08) = buckets.data();
    *reinterpret_cast<int32_t*>(map_hdr + 0x10)  = 0;
    *reinterpret_cast<int32_t*>(map_hdr + 0x14)  = kMask;
    map_hdr[0x18]                                = kMaxPsl;

    // Empty map returns nullptr
    check(mts::probe_fleet_combat_map(map_hdr, 42u) == nullptr, "empty map returns nullptr");

    // Insert 40 keys using Robin-Hood linear probing
    std::vector<uint32_t> keys;
    int32_t count = 0;
    for (uint32_t k = 100u; k < 140u; ++k) {
        const uint32_t h = mts::fnv1a_u32(k);
        size_t idx = static_cast<size_t>(static_cast<int32_t>(h) & kMask);
        uint8_t psl = 1;
        uint32_t cur_key = k;
        uint16_t cur_tag = static_cast<uint16_t>(k ^ 0x5A5Au);
        for (;;) {
            uint8_t* b = buckets.data() + idx * 0xC0u;
            if (b[0x04] == 0) {
                b[0x04] = psl;
                *reinterpret_cast<uint32_t*>(b + 0x08) = cur_key;
                *reinterpret_cast<uint16_t*>(b + 0x10 + 0xa8) = cur_tag;
                break;
            }
            if (b[0x04] < psl) {
                std::swap(b[0x04], psl);
                std::swap(*reinterpret_cast<uint32_t*>(b + 0x08), cur_key);
                std::swap(*reinterpret_cast<uint16_t*>(b + 0x10 + 0xa8), cur_tag);
            }
            ++idx;
            ++psl;
        }
        keys.push_back(k);
        ++count;
    }
    *reinterpret_cast<int32_t*>(map_hdr + 0x10) = count;

    int hits_ok = 0;
    for (uint32_t k : keys) {
        const uint8_t* val = mts::probe_fleet_combat_map(map_hdr, k);
        if (val && *reinterpret_cast<const uint16_t*>(val + 0xa8) == static_cast<uint16_t>(k ^ 0x5A5Au)) {
            ++hits_ok;
        }
    }
    check(hits_ok == static_cast<int>(keys.size()), "All 40 Robin-Hood inserted keys found with exact values");

    int miss_ok = 0;
    for (uint32_t k = 5000u; k < 5500u; ++k) {
        if (mts::probe_fleet_combat_map(map_hdr, k) == nullptr) ++miss_ok;
    }
    check(miss_ok == 500, "All 500 absent keys cleanly return nullptr");
}

#ifdef _WIN32
bool read_pe_rva_bytes(const char* exe_path, uint32_t rva, uint8_t* out, size_t len) {
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;
    std::vector<IMAGE_SECTION_HEADER> secs(nt.FileHeader.NumberOfSections);
    f.read(reinterpret_cast<char*>(secs.data()),
           static_cast<std::streamsize>(secs.size() * sizeof(IMAGE_SECTION_HEADER)));
    for (const auto& s : secs) {
        const uint32_t va = s.VirtualAddress;
        const uint32_t sz = (s.Misc.VirtualSize > s.SizeOfRawData) ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (rva >= va && rva + len <= va + sz) {
            const uint32_t file_off = s.PointerToRawData + (rva - va);
            f.seekg(file_off, std::ios::beg);
            f.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len));
            return f.good();
        }
    }
    return false;
}

void test_pe64_signatures() {
    std::printf("[Test 5] Byte-for-byte PE64 static audit of all 9 opt_micro RVAs against stellaris.exe...\n");
    const mts::MicroHookVerifyEntry* entries = nullptr;
    const size_t count = mts::get_micro_verify_table(&entries);
    check(count == 9u, "Expected exactly 9 opt_micro verification entries");

    const char* kExe = resolve_v462_stellaris_exe();
    if (!kExe) {
        std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    for (size_t i = 0; i < count; ++i) {
        const auto& e = entries[i];
        uint8_t actual[32] = {};
        const bool read_ok = read_pe_rva_bytes(kExe, e.rva, actual, 32u);
        check(read_ok, e.name);
        if (!read_ok) continue;

        const bool bytes_ok = (std::memcmp(actual, e.expected_bytes, e.len) == 0);
        check(bytes_ok, e.name);
        if (!bytes_ok) {
            std::printf("    MISMATCH @ 0x%08x (%s)\n", e.rva, e.name);
        }

        if (!e.is_code_patch) {
            // Verify clean >=5B stealable prologue without short branches or rets
            uint32_t stolen = 0;
            bool bad = false;
            while (stolen < 5u) {
                const auto d = mts::decode_x64_insn(actual + stolen, 32u - stolen);
                if (!d.valid || d.is_short_br || d.is_ret) {
                    bad = true;
                    break;
                }
                stolen += d.len;
            }
            check(!bad && stolen >= 5u, e.name);
        }
    }
}

void test_disabled_mode_and_json() {
    std::printf("[Test 6] Zero-overhead disabled mode & JSON telemetry...\n");
    SetEnvironmentVariableW(L"MTS_OPT_MICRO", L"0");
    mts::MtContext ctx{};
    ctx.exe_base           = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    ctx.physical_cores     = 8;
    ctx.logical_processors = 16;

    const auto res = mts::init_opt_micro(ctx);
    check(!res.enabled && !res.installed && res.hooks_ok == 0 && res.hooks_failed == 0,
          "MTS_OPT_MICRO=0 installs 0 hooks with zero overhead");

    char jbuf[1024] = {};
    size_t jpos = 0;
    mts::append_opt_micro_json(jbuf, sizeof(jbuf), &jpos);
    check(std::strstr(jbuf, "\"enabled\": false") != nullptr, "Disabled JSON emits enabled:false");

    // Test near-exec stub & ABI stack alignment live on an RWX mock target
    mts::hook_engine_init(ctx.exe_base);
    uint8_t* mock_fn = static_cast<uint8_t*>(mts::mts_alloc_near_exec(ctx.exe_base, 64u));
    check(mock_fn != nullptr, "mts_alloc_near_exec succeeded");
    if (mock_fn) {
        // Simple 64-bit function: mov eax, ecx; add eax, edx; ret (padded with 12B clean prologue)
        // sub rsp, 0x28; mov eax, ecx; add eax, edx; add rsp, 0x28; ret
        static constexpr uint8_t kMockCode[] = {
            0x48, 0x83, 0xEC, 0x28,             // sub rsp, 0x28 (4B)
            0x89, 0xC8,                         // mov eax, ecx (2B) -> stolen >= 6B
            0x01, 0xD0,                         // add eax, edx (2B)
            0x48, 0x83, 0xC4, 0x28,             // add rsp, 0x28 (4B)
            0xC3                                // ret
        };
        std::memcpy(mock_fn, kMockCode, sizeof(kMockCode));
        FlushInstructionCache(GetCurrentProcess(), mock_fn, sizeof(kMockCode));

        using AddFn = int (__fastcall*)(int, int);
        static AddFn s_orig = nullptr;
        auto detour = +[](int a, int b) -> int {
            // Verify 16-byte stack alignment via aligned SSE write on stack
            alignas(16) __m128i aligned_tmp = _mm_set1_epi32(a + b);
            volatile int out = _mm_cvtsi128_si32(aligned_tmp);
            return s_orig(out, 100);
        };
        const bool det_ok = mts::mts_install_detour(
            "MockAdd", reinterpret_cast<uintptr_t>(mock_fn),
            reinterpret_cast<void*>(detour), reinterpret_cast<void**>(&s_orig),
            kMockCode, 12u);
        check(det_ok && s_orig != nullptr, "Live detour install on mock function succeeded");
        if (det_ok) {
            const int r = reinterpret_cast<AddFn>(mock_fn)(17, 25);
            check(r == 142, "Live detoured mock function returned exact expected value (17+25+100=142)");
        }
        mts::mts_uninstall_all_detours();
    }
    mts::shutdown_opt_micro(false);
}
#endif // _WIN32

} // namespace

int main() {
    std::printf("=== Stage 3B opt_micro Standalone Verification Suite ===\n");
    test_sin_lut();
    test_isqrt64();
    test_fixed_math_and_angle_step();
    test_robin_hood_map_probe();
#ifdef _WIN32
    test_pe64_signatures();
    test_disabled_mode_and_json();
#endif

    std::printf("\n=== test_micro Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
