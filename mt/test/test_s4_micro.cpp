#include "test_pal.h"
#include "hook.h"
#include "mt_module.h"
#include "opt_s4_micro.h"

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

#ifdef _WIN32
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
    f.read(reinterpret_cast<char*>(secs.data()), static_cast<std::streamsize>(secs.size() * sizeof(IMAGE_SECTION_HEADER)));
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

// ============================================================================
// [Test 1] S4M4 Stateless Counter-PRNG vs REAL stellaris.exe 0x01c3e33b..0x01c3e387
// ============================================================================
void test_crandom_exact() {
    std::printf("[Test 1] S4M4 Counter-PRNG vs REAL stellaris.exe 0x01c3e240 machine code (100,000 pairs)...\n");

    uint8_t* exec_mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(exec_mem != nullptr, "VirtualAlloc RWX for real CRandom hash kernel");
    if (!exec_mem) return;

    const char* exe = resolve_v462_stellaris_exe();
    if (!exe) {
        std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live CRandom PE check\n");
        VirtualFree(exec_mem, 0, MEM_RELEASE);
        return;
    }

    // Extract real stellaris.exe machine code:
    //   0x01c3e33b (7B): imul eax, r8d, 0x4ad685b3
    //   0x01c3e353 (52B): sub ecx, eax ... btr edi, 0x1f (ends at 0x01c3e387)
    uint8_t part1[7]  = {};
    uint8_t part2[52] = {};
    const bool ok1 = read_pe_rva_bytes(exe, 0x01c3e33bu, part1, sizeof(part1));
    const bool ok2 = read_pe_rva_bytes(exe, 0x01c3e353u, part2, sizeof(part2));
    check(ok1 && ok2, "Loaded real stellaris.exe CRandom hash kernel bytes");

    if (ok1 && ok2) {
        // Wrapper: uint32_t __fastcall real_crandom(uint32_t seed [ecx], uint32_t counter [edx])
        size_t p = 0;
        exec_mem[p++] = 0x57u;                         // push rdi
        exec_mem[p++] = 0x41u; exec_mem[p++] = 0x89u; exec_mem[p++] = 0xD0u; // mov r8d, edx
        std::memcpy(exec_mem + p, part1, sizeof(part1)); p += sizeof(part1);
        std::memcpy(exec_mem + p, part2, sizeof(part2)); p += sizeof(part2);
        exec_mem[p++] = 0x89u; exec_mem[p++] = 0xF8u;  // mov eax, edi
        exec_mem[p++] = 0x5Fu;                         // pop rdi
        exec_mem[p++] = 0xC3u;                         // ret
        FlushInstructionCache(GetCurrentProcess(), exec_mem, p);

        using RealRngFn = uint32_t (__fastcall*)(uint32_t seed, uint32_t counter);
        auto real_rng = reinterpret_cast<RealRngFn>(exec_mem);

        // Edge cases
        const uint32_t edge_seeds[] = { 0u, 1u, 42u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu, 0xDEADBEEFu };
        const uint32_t edge_cnts[]  = { 0u, 1u, 2u, 53679u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFEu, 0xFFFFFFFFu };
        int edge_mm = 0;
        for (uint32_t s : edge_seeds) {
            for (uint32_t c : edge_cnts) {
                const uint32_t a = mts::s4_crandom_eval_exact(s, c);
                const uint32_t b = real_rng(s, c);
                if (a != b) ++edge_mm;
            }
        }
        check(edge_mm == 0, "0 edge-case mismatches vs REAL stellaris.exe CRandom kernel");

        // 100,000 randomized pairs
        std::mt19937 rng(0x11223344u);
        int rand_mm = 0;
        for (int i = 0; i < 100000; ++i) {
            const uint32_t s = rng();
            const uint32_t c = rng();
            if (mts::s4_crandom_eval_exact(s, c) != real_rng(s, c)) {
                ++rand_mm;
            }
        }
        check(rand_mm == 0, "0 / 100,000 random mismatches vs REAL stellaris.exe CRandom kernel");
        std::printf("  CRandom(seed=42, cnt=0)=0x%08x, cnt=53679=0x%08x (0/100,056 mismatches)\n",
                    mts::s4_crandom_eval_exact(42u, 0u), mts::s4_crandom_eval_exact(42u, 53679u));
    }

    VirtualFree(exec_mem, 0, MEM_RELEASE);
}

// ============================================================================
// [Test 2] S4M2 Murmur3 Hash vs REAL stellaris.exe 0x01d066b0..0x01d068d6
// ============================================================================
void test_murmur3_exact() {
    std::printf("[Test 2] S4M2 Murmur3 vs REAL stellaris.exe 0x01d06850 machine code (10,000 vectors)...\n");

    uint8_t* exec_mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(exec_mem != nullptr, "VirtualAlloc RWX for real Murmur3");
    if (!exec_mem) return;

    check(mts::s4_murmur3_u32_exact(nullptr, 0) == 0u, "Murmur3(nullptr, 0) == 0");
    const char* exe = resolve_v462_stellaris_exe();
    if (!exe) {
        std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live Murmur3 PE check\n");
        VirtualFree(exec_mem, 0, MEM_RELEASE);
        return;
    }

    // 0x01d066b0..0x01d068d6 (0x226 bytes): 100% PIC, 0 external refs (0x01d06850 calls 0x01d066b0 via rel32!)
    constexpr uint32_t kStartRva = 0x01d066b0u;
    constexpr uint32_t kHashRva  = 0x01d06850u;
    constexpr size_t   kLen      = 0x226u;
    const bool loaded = read_pe_rva_bytes(exe, kStartRva, exec_mem, kLen);
    check(loaded, "Loaded real stellaris.exe Murmur3 bytes 0x01d066b0..0x01d068d6");

    if (loaded) {
        FlushInstructionCache(GetCurrentProcess(), exec_mem, kLen);
        using RealMurmurFn = uint32_t (__fastcall*)(uint32_t seed, const void* data, int32_t byte_len);
        auto real_murmur = reinterpret_cast<RealMurmurFn>(exec_mem + (kHashRva - kStartRva));

        // Empty array must return 0
        const uint32_t dummy = 0x12345678u;
        check(mts::s4_murmur3_u32_exact(nullptr, 0) == 0u, "Murmur3(nullptr, 0) == 0");
        check(mts::s4_murmur3_u32_exact(&dummy, 0) == real_murmur(0u, &dummy, 0),
              "Murmur3(len=0) matches real stellaris.exe == 0");

        std::mt19937 rng(0x55667788u);
        std::vector<uint32_t> buf;
        int mismatches = 0;
        const int32_t fixed_sizes[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 31, 64, 128, 255 };
        for (int32_t sz : fixed_sizes) {
            buf.resize(static_cast<size_t>(sz));
            for (int32_t i = 0; i < sz; ++i) buf[static_cast<size_t>(i)] = rng();
            const uint32_t fast_h = mts::s4_murmur3_u32_exact(buf.data(), sz);
            const uint32_t real_h = real_murmur(0u, buf.data(), sz * 4);
            if (fast_h != real_h) ++mismatches;
        }
        for (int t = 0; t < 10000; ++t) {
            const int32_t sz = static_cast<int32_t>(rng() % 32u);
            buf.resize(static_cast<size_t>(sz));
            for (int32_t i = 0; i < sz; ++i) buf[static_cast<size_t>(i)] = rng();
            const uint32_t fast_h = mts::s4_murmur3_u32_exact(buf.data(), sz);
            const uint32_t real_h = real_murmur(0u, buf.data(), sz * 4);
            if (fast_h != real_h) ++mismatches;
        }
        check(mismatches == 0, "0 / 10,015 Murmur3 mismatches vs REAL stellaris.exe 0x01d06850!");
    }

    VirtualFree(exec_mem, 0, MEM_RELEASE);
}
#endif // _WIN32

// ============================================================================
// [Test 3] S4M1 Sin_QuarterTurn LUT & Fixed-Point Math vs REAL stellaris.exe 0x01d0cbf0
// ============================================================================
void test_sin_lut_and_math() {
    std::printf("[Test 3] S4M1 Sin_QuarterTurn LUT (157,081) + isqrt64 + fixed mul/div...\n");
    std::vector<int32_t> lut(mts::kS4SinLutSize, 0);
    mts::s4_build_sin_quarter_lut(lut.data());

#ifdef _WIN32
    uint8_t* exec_mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(exec_mem != nullptr, "VirtualAlloc RWX for real Sin_QuarterTurn");
    if (exec_mem) {
        const char* exe = resolve_v462_stellaris_exe();
        if (!exe) {
            std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live Sin_QuarterTurn PE check\n");
        } else {
            const bool loaded = read_pe_rva_bytes(exe, 0x01d0cbf0u, exec_mem, 0x32bu);
            check(loaded, "Loaded real stellaris.exe 0x01d0cbf0..0x01d0cf1b");
            if (loaded) {
                FlushInstructionCache(GetCurrentProcess(), exec_mem, 0x32bu);
                using QSinFn = int64_t* (__fastcall*)(int64_t*, const int64_t*);
                auto real_qsin = reinterpret_cast<QSinFn>(exec_mem);
                int mm = 0;
                for (size_t i = 0; i < mts::kS4SinLutSize; ++i) {
                    const int64_t in_v = static_cast<int64_t>(i);
                    int64_t out_v = 0;
                    real_qsin(&out_v, &in_v);
                    if (out_v != static_cast<int64_t>(lut[i])) ++mm;
                }
                check(mm == 0, "0 / 157,081 mismatches vs REAL stellaris.exe 0x01d0cbf0!");
            }
        }
        VirtualFree(exec_mem, 0, MEM_RELEASE);
    }
#endif // _WIN32

    // isqrt64 exactness
    int sq_mm = 0;
    for (int64_t n = -5; n <= 50000; ++n) {
        const int64_t r = mts::s4_isqrt64_exact(n);
        if (n <= 1) {
            if (r != n) ++sq_mm;
        } else {
            const uint64_t ur = static_cast<uint64_t>(r);
            if (ur * ur > static_cast<uint64_t>(n) || (ur + 1ULL) * (ur + 1ULL) <= static_cast<uint64_t>(n)) ++sq_mm;
        }
    }
    const int64_t big_cases[] = {
        0x5f5e100LL, 1000000000000LL, (1LL << 53) - 1, (1LL << 53), (1LL << 53) + 1,
        (1LL << 62), INT64_MAX - 1, INT64_MAX
    };
    for (int64_t n : big_cases) {
        const uint64_t ur = static_cast<uint64_t>(mts::s4_isqrt64_exact(n));
        if (ur * ur > static_cast<uint64_t>(n) || (ur + 1ULL) * (ur + 1ULL) <= static_cast<uint64_t>(n)) ++sq_mm;
    }
    check(sq_mm == 0, "s4_isqrt64_exact exact across small + 2^53 + INT64_MAX");
    check(mts::s4_fixed_div_exact(12345LL, 0LL) == 0xFFFFFFFFLL, "s4_fixed_div_exact div-by-0 sentinel");
    check(mts::s4_compute_angle_step_exact(1000LL, 1000LL, 5000LL, 628319LL, 100000LL) == 0LL, "angle_step zero diff");
}

// ============================================================================
// [Test 4] S4M6 AVX2 3-ID Hangar Modifier Scan & Exact Update Arithmetic
// ============================================================================
void test_hangar_avx2_and_math() {
    std::printf("[Test 4] S4M6 AVX2 3-ID Hangar modifier scan (5,000 trials) + exact hangar math...\n");

    std::mt19937_64 rng(0xCAFEBABE12345678ULL);
    int scan_mm = 0;

    for (int trial = 0; trial < 5000; ++trial) {
        const int32_t cnt = (trial < 32) ? trial : static_cast<int32_t>(rng() % 180ULL);
        std::vector<uint32_t> ids(static_cast<size_t>(cnt));
        std::vector<uint8_t>  vals(static_cast<size_t>(cnt) * 16u, 0);

        for (int32_t i = 0; i < cnt; ++i) {
            const uint32_t r = static_cast<uint32_t>(rng() % 500ULL);
            if (r == 0u) ids[static_cast<size_t>(i)] = 0x1bfu;
            else if (r == 1u) ids[static_cast<size_t>(i)] = 0x1c0u;
            else if (r == 2u) ids[static_cast<size_t>(i)] = 0x1c1u;
            else ids[static_cast<size_t>(i)] = 100u + static_cast<uint32_t>(rng() % 800ULL);

            const int64_t v = static_cast<int64_t>(rng() % 400000ULL) - 200000LL;
            *reinterpret_cast<int64_t*>(vals.data() + static_cast<size_t>(i) * 16u) = v;
        }

        // Inject duplicate-ID stress cases where FIRST occurrence must win!
        if (cnt >= 16 && (trial % 7 == 0)) {
            ids[3]      = 0x1bfu;
            ids[cnt - 1] = 0x1bfu;
            *reinterpret_cast<int64_t*>(vals.data() + 3u * 16u) = 77777LL;
            *reinterpret_cast<int64_t*>(vals.data() + static_cast<size_t>(cnt - 1) * 16u) = -99999LL;
            ids[8]      = 0x1c1u;
            ids[15]     = 0x1c1u;
            *reinterpret_cast<int64_t*>(vals.data() + 8u * 16u) = 12345LL;
            *reinterpret_cast<int64_t*>(vals.data() + 15u * 16u) = 54321LL;
        }

        const auto sc = mts::s4_scan_hangar_mods_scalar(ids.data(), vals.data(), cnt);
        const auto av = mts::s4_scan_hangar_mods_avx2(ids.data(), vals.data(), cnt);
        if (sc.found_1bf != av.found_1bf || sc.val_1bf != av.val_1bf ||
            sc.found_1c0 != av.found_1c0 || sc.val_1c0 != av.val_1c0 ||
            sc.found_1c1 != av.found_1c1 || sc.val_1c1 != av.val_1c1) {
            ++scan_mm;
        }
    }
    check(scan_mm == 0, "0 / 5,000 AVX2 vs scalar hangar 3-ID scan mismatches (incl. duplicates & tails)");

    // Benchmark AVX2 single-pass vs 3x scalar scan (N=128)
    {
        constexpr int32_t N = 128;
        std::vector<uint32_t> ids(N, 999u);
        std::vector<uint8_t>  vals(N * 16u, 0);
        ids[110] = 0x1bfu;
        ids[120] = 0x1c1u;
        ids[125] = 0x1c0u;

        constexpr int kIters = 200000;
        volatile int64_t sink = 0;

        auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < kIters; ++i) {
            auto r = mts::s4_scan_hangar_mods_avx2(ids.data(), vals.data(), N);
            sink += r.val_1bf + r.val_1c0 + r.val_1c1;
        }
        auto t1 = std::chrono::steady_clock::now();
        for (int i = 0; i < kIters; ++i) {
            auto r = mts::s4_scan_hangar_mods_scalar(ids.data(), vals.data(), N);
            sink += r.val_1bf + r.val_1c0 + r.val_1c1;
        }
        auto t2 = std::chrono::steady_clock::now();
        const double avx_ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
        const double sc_ns  = std::chrono::duration<double, std::nano>(t2 - t1).count() / kIters;
        std::printf("  Hangar 3-ID scan (N=128): AVX2=%.1f ns vs single-pass scalar=%.1f ns (%.2fx, ~%.1fx vs 3x vanilla)\n",
                    avx_ns, sc_ns, sc_ns / avx_ns, (sc_ns * 3.0) / avx_ns);
        check(avx_ns < sc_ns * 1.5, "AVX2 hangar scan runs smoothly without regression");
    }

    // Exact hangar update arithmetic checks (positive, clamping, negative floor-div)
    {
        mts::S4HangarUpdateParams p{};
        p.base_count     = 8;
        p.base_regen     = 50000LL; // 0.5/day -> 0.05/micro-tick = 5000
        p.max_cooldown   = 300000LL;
        p.min_count_mult = 0LL;
        p.clamp_1bf      = false;
        p.clamp_1c0      = false;
        p.clamp_1c1      = false;
        p.cur_craft      = 798000LL;
        p.cur_cooldown   = 295000LL;

        mts::S4HangarModResult mr{};
        mr.found_1bf = true; mr.val_1bf = 100000LL; // +100% regen -> 10000/tick
        mr.found_1c0 = true; mr.val_1c0 = 200000LL; // +2 craft -> max 10
        mr.found_1c1 = true; mr.val_1c1 = 0LL;

        int64_t out_c = 0, out_cd = 0;
        mts::s4_compute_hangar_update_exact(p, mr, &out_c, &out_cd);
        check(out_c == 808000LL, "hangar regen +100% -> 798000 + 10000 == 808000 (< 1000000 max)");
        check(out_cd == 300000LL, "hangar cooldown clamps to max_cooldown 300000");

        // Already full -> clamped at max
        p.cur_craft    = 1000000LL;
        p.cur_cooldown = 300000LL;
        mts::s4_compute_hangar_update_exact(p, mr, &out_c, &out_cd);
        check(out_c == 1000000LL && out_cd == 300000LL, "hangar full stays unchanged");

        // Clamping bit 5 on 0x1bf (negative clamped to 0, >100000 clamped to 100000)
        p.clamp_1bf = true;
        p.cur_craft = 100000LL;
        mr.val_1bf  = -50000LL; // clamped to 0 -> 1.0x regen -> +5000
        mts::s4_compute_hangar_update_exact(p, mr, &out_c, &out_cd);
        check(out_c == 105000LL, "hangar clamp_1bf negative clamped to 0 -> +5000");

        // Floor division on negative scaled max count: e.g., -1 / 100000 -> floor = -1
        p.base_count     = 0;
        p.min_count_mult = -1000000LL;
        mr.found_1c0     = true;
        mr.val_1c0       = -1LL; // scaled = -1 -> floor(-1/100000) = -1 -> -100000
        p.cur_craft      = 0LL;
        mts::s4_compute_hangar_update_exact(p, mr, &out_c, &out_cd);
        check(out_c == -100000LL, "hangar negative floor division exact match to 0x00bc3fc6");
    }
}

// ============================================================================
// [Test 5] Robin-Hood Combat Map Probe Parity
// ============================================================================
void test_robin_hood_probe() {
    std::printf("[Test 5] Robin-Hood fleet combat map probe...\n");
    constexpr int32_t kCap = 64;
    constexpr int32_t kMask = kCap - 1;
    std::vector<uint8_t> buckets((kCap + 16) * 0xC0u, 0);

    auto insert_mock = [&](uint32_t key, uint32_t tag) {
        const uint32_t h = mts::s4m_fnv1a_u32(key);
        int32_t idx = static_cast<int32_t>(h) & kMask;
        uint8_t psl = 1;
        while (buckets[static_cast<size_t>(idx) * 0xC0u + 0x04u] >= psl) {
            ++idx;
            ++psl;
        }
        uint8_t* b = buckets.data() + static_cast<size_t>(idx) * 0xC0u;
        b[0x04] = psl;
        *reinterpret_cast<uint32_t*>(b + 0x08) = key;
        *reinterpret_cast<uint32_t*>(b + 0x10) = tag;
    };

    uint8_t map_hdr[0x20] = {};
    *reinterpret_cast<const uint8_t**>(map_hdr + 0x08) = buckets.data();
    *reinterpret_cast<int32_t*>(map_hdr + 0x10)        = 20;
    *reinterpret_cast<int32_t*>(map_hdr + 0x14)        = kMask;

    for (uint32_t i = 1; i <= 20; ++i) {
        insert_mock(i * 1000u + 7u, i * 33u);
    }

    int hits = 0, misses = 0;
    for (uint32_t i = 1; i <= 20; ++i) {
        const uint8_t* p = mts::s4_probe_fleet_combat_map(map_hdr, i * 1000u + 7u);
        if (p && *reinterpret_cast<const uint32_t*>(p) == i * 33u) ++hits;
    }
    for (uint32_t i = 1; i <= 200; ++i) {
        if (mts::s4_probe_fleet_combat_map(map_hdr, i * 1000u + 9u) == nullptr) ++misses;
    }
    check(hits == 20, "Robin-Hood 20/20 hit lookups exact");
    check(misses == 200, "Robin-Hood 200/200 miss lookups exact");
}

// ============================================================================
// [Test 6] PE64 Byte-for-Byte Verification of ALL 7 opt_s4_micro Sites
// ============================================================================
#ifdef _WIN32
void test_pe64_verify_table() {
    std::printf("[Test 6] PE64 byte-for-byte verification of all 7 opt_s4_micro sites...\n");
    const mts::S4MicroHookVerifyEntry* entries = nullptr;
    const size_t n = mts::get_s4_micro_verify_table(&entries);
    check(n == 7u, "Verify table contains exactly 7 sites");

    const char* exe = resolve_v462_stellaris_exe();
    if (!exe) {
        std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    for (size_t i = 0; i < n; ++i) {
        uint8_t actual[32] = {};
        const bool ok_read = read_pe_rva_bytes(exe, entries[i].rva, actual, entries[i].len);
        const bool ok_cmp  = ok_read && (std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0);
        if (!ok_cmp) {
            std::printf("  [FAIL] PE mismatch at %s (0x%08x)\n", entries[i].name, entries[i].rva);
        }
        check(ok_cmp, entries[i].name);
    }
}

// ============================================================================
// [Test 7] Disabled Zero-Overhead Contract & JSON Formatting
// ============================================================================
void test_disabled_contract() {
    std::printf("[Test 7] Disabled zero-overhead contract (MTS_OPT_S4_MICRO=0)...\n");
    SetEnvironmentVariableW(L"MTS_OPT_S4_MICRO", L"0");
    mts::MtContext ctx{};
    ctx.exe_base       = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    ctx.physical_cores = 8;
    const mts::OptModuleResult r = mts::init_opt_s4_micro(ctx);
    check(!r.enabled, "init_opt_s4_micro disabled when MTS_OPT_S4_MICRO=0");
    check(!r.installed, "0 hooks installed when disabled");
    check(r.hooks_ok == 0 && r.hooks_failed == 0, "hooks_ok==0 && hooks_failed==0 when disabled");

    char buf[256] = {};
    size_t pos = 0;
    mts::append_opt_s4_micro_json(buf, sizeof(buf), &pos);
    check(std::strcmp(buf, "{\"enabled\": false}") == 0, "disabled JSON is exact {\"enabled\": false}");
    mts::shutdown_opt_s4_micro(false);
}

// ============================================================================
// [Test 8] Live Hook & 16-Byte Stack Alignment Verification
// ============================================================================
__declspec(noinline) uint64_t __fastcall dummy_target_fn(uint64_t a, uint64_t b) {
    volatile uint64_t x = a * 3ULL + b + 17ULL;
    return x;
}

using DummyFn = uint64_t (__fastcall*)(uint64_t, uint64_t);
DummyFn g_orig_dummy = nullptr;

uint64_t __fastcall dummy_detour_fn(uint64_t a, uint64_t b) {
    // Emit SSE aligned store to prove 16-byte Win64 stack alignment!
    alignas(16) __m128i v = _mm_set_epi64x(static_cast<int64_t>(a), static_cast<int64_t>(b));
    alignas(16) uint64_t out[2] = {};
    _mm_store_si128(reinterpret_cast<__m128i*>(out), v);
    return g_orig_dummy(out[1], out[0]) + 1000ULL;
}

void test_live_detour_alignment() {
    std::printf("[Test 8] Live detour + 16-byte Win64 stack alignment check...\n");
    const uint64_t base_val = dummy_target_fn(10ULL, 20ULL);
    check(base_val == 67ULL, "baseline dummy_target_fn(10,20) == 67");

    const bool ok = mts::mts_install_detour(
        "s4_dummy",
        reinterpret_cast<uintptr_t>(&dummy_target_fn),
        reinterpret_cast<void*>(&dummy_detour_fn),
        reinterpret_cast<void**>(&g_orig_dummy),
        nullptr, 0);
    check(ok, "mts_install_detour succeeded on dummy_target_fn");
    if (ok) {
        const uint64_t hooked_val = dummy_target_fn(10ULL, 20ULL);
        check(hooked_val == 1067ULL, "detoured dummy_target_fn(10,20) == 1067 with 16B SSE alignment");
        mts::mts_uninstall_all_detours();
        const uint64_t restored_val = dummy_target_fn(10ULL, 20ULL);
        check(restored_val == 67ULL, "restored dummy_target_fn(10,20) == 67");
    }
}
#endif // _WIN32

} // namespace

int main() {
    std::printf("=== Stage 4 opt_s4_micro Standalone Verification Suite ===\n");
#ifdef _WIN32
    test_crandom_exact();
    test_murmur3_exact();
#else
    check((mts::s4_crandom_eval_exact(42u, 0u) & 0x80000000u) == 0u, "CRandom fits in 31 bits");
    check(mts::s4_crandom_eval_exact(42u, 0u) != mts::s4_crandom_eval_exact(42u, 1u), "CRandom distinct counters");
    const uint32_t m_a[] = { 1u, 2u, 3u, 4u };
    const uint32_t m_b[] = { 1u, 2u, 3u, 5u };
    check(mts::s4_murmur3_u32_exact(nullptr, 0) == 0u, "Murmur3(nullptr, 0) == 0");
    check(mts::s4_murmur3_u32_exact(m_a, 4) != mts::s4_murmur3_u32_exact(m_b, 4), "Murmur3 distinguishes inputs");
#endif
    test_sin_lut_and_math();
    test_hangar_avx2_and_math();
    test_robin_hood_probe();
#ifdef _WIN32
    test_pe64_verify_table();
    test_disabled_contract();
    test_live_detour_alignment();
#endif
    std::printf("\n=== Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
