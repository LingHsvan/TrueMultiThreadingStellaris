#include "../src/target_detect.h"
#include "../src/v314/v314_dispatch.h"
#include "../src/probe.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>
#include <windows.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
        ++g_failures; \
    } else { \
        std::printf("[PASS] %s\n", (msg)); \
    } \
} while (0)

static void write_synthetic_pe64(
    uint8_t* buf,
    uint32_t time_date_stamp,
    uint32_t size_of_image)
{
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf);
    dos->e_magic  = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(buf + 0x80);
    nt->Signature                    = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine           = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.TimeDateStamp     = time_date_stamp;
    nt->OptionalHeader.Magic         = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage   = size_of_image;
}

static volatile uint64_t g_v314_sink = 0;

#pragma optimize("", off)
__declspec(noinline) static void fn_v314_advance_tick(uint8_t* gs) {
    g_v314_sink += gs[0xa24];
    gs[0xa24] = 0;
}
#pragma optimize("", on)

int main() {
    std::printf("=== stellaris_mt Target Detect & v3.14 Dispatch Self-Test ===\n");

    // 1. Null / unmapped / invalid pointer safety
    {
        mts::TargetBuildInfo null_info = mts::detect_stellaris_target(0);
        CHECK(null_info.target == mts::StellarisTarget::Unsupported &&
              null_info.time_date_stamp == 0 &&
              null_info.size_of_image == 0,
              "detect_stellaris_target(0) safely returns Unsupported");

        void* unmapped_hdr = VirtualAlloc(nullptr, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(unmapped_hdr != nullptr, "VirtualAlloc MEM_RESERVE for unmapped header test");
        if (unmapped_hdr) {
            mts::TargetBuildInfo unm_info = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(unmapped_hdr));
            CHECK(unm_info.target == mts::StellarisTarget::Unsupported,
                  "detect_stellaris_target rejects unmapped MEM_RESERVE base safely");
            VirtualFree(unmapped_hdr, 0, MEM_RELEASE);
        }

        std::vector<uint8_t> junk(4096, 0xCC);
        mts::TargetBuildInfo junk_info = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(junk.data()));
        CHECK(junk_info.target == mts::StellarisTarget::Unsupported,
              "detect_stellaris_target rejects non-PE buffer");
    }

    // 2. Host test binary is NOT stellaris.exe -> must classify as Unsupported
    {
        uintptr_t self_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
        mts::TargetBuildInfo self_info = mts::detect_stellaris_target(self_base);
        CHECK(self_info.target == mts::StellarisTarget::Unsupported &&
              self_info.size_of_image > 0,
              "detect_stellaris_target classifies test_target_detect.exe as Unsupported");
    }

    // 3. Synthetic v3.14.1592653 (b9c5) virtual image: symmetric 3-factor gate
    //    (TimeDateStamp == 0x67E6BAF7, SizeOfImage == 0x03011000, AdvanceTick @ 0x00165e10)
    {
        constexpr size_t kV314ReserveBytes = mts::target_const::kV314SizeOfImage + 0x2000u;
        void* mem = VirtualAlloc(nullptr, kV314ReserveBytes, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(mem != nullptr, "VirtualAlloc MEM_RESERVE for synthetic v3.14 image");
        if (mem) {
            void* hdr_page = VirtualAlloc(mem, 0x1000, MEM_COMMIT, PAGE_READWRITE);
            CHECK(hdr_page != nullptr, "VirtualAlloc commit v3.14 PE header page");

            auto* base = static_cast<uint8_t*>(mem);
            write_synthetic_pe64(base, mts::target_const::kV314TimeDateStamp, mts::target_const::kV314SizeOfImage);

            // (a) Unmapped AdvanceTick page (0x00165e10) -> safely returns Unsupported
            mts::TargetBuildInfo unmapped = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
            CHECK(unmapped.target == mts::StellarisTarget::Unsupported,
                  "detect_stellaris_target safely rejects v3.14 image when 0x00165e10 page is unmapped");

            void* sig_page = VirtualAlloc(base + (mts::target_const::kV314AdvanceTickRva & ~0xFFFull),
                                          0x1000, MEM_COMMIT, PAGE_READWRITE);
            CHECK(sig_page != nullptr, "VirtualAlloc commit v3.14 AdvanceTick signature page");
            if (sig_page) {
                // (b) Wrong AdvanceTick prologue -> Unsupported
                std::memset(base + mts::target_const::kV314AdvanceTickRva, 0x90, 12);
                mts::TargetBuildInfo wrong_sig = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(wrong_sig.target == mts::StellarisTarget::Unsupported,
                      "detect_stellaris_target rejects wrong v3.14 AdvanceTick prologue");

                // Write exact v3.14 12-byte prologue
                std::memcpy(base + mts::target_const::kV314AdvanceTickRva,
                            mts::target_const::kV314AdvanceTickSig,
                            sizeof(mts::target_const::kV314AdvanceTickSig));

                // (c) PAGE_GUARD on AdvanceTick page -> safely rejected without triggering guard exception
                DWORD old_prot = 0;
                if (VirtualProtect(sig_page, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old_prot)) {
                    mts::TargetBuildInfo guarded = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                    CHECK(guarded.target == mts::StellarisTarget::Unsupported,
                          "detect_stellaris_target safely rejects PAGE_GUARD v3.14 AdvanceTick page");
                    VirtualProtect(sig_page, 0x1000, PAGE_READWRITE, &old_prot);
                }

                // (d) Exact (TimeDateStamp, SizeOfImage, AdvanceTickSig) -> V314_B9C5
                mts::TargetBuildInfo v314 = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(v314.target == mts::StellarisTarget::V314_B9C5 &&
                      v314.time_date_stamp == mts::target_const::kV314TimeDateStamp &&
                      v314.size_of_image == mts::target_const::kV314SizeOfImage &&
                      std::strcmp(v314.label, "Circinus v3.14.1592653 (b9c5)") == 0,
                      "detect_stellaris_target identifies exact Circinus v3.14.1592653 (b9c5)");

                // (e) Drifted TimeDateStamp with valid SizeOfImage + prologue -> Unsupported
                write_synthetic_pe64(base, mts::target_const::kV314TimeDateStamp + 1u, mts::target_const::kV314SizeOfImage);
                mts::TargetBuildInfo bad_ts = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(bad_ts.target == mts::StellarisTarget::Unsupported,
                      "detect_stellaris_target rejects v3.14 image with drifted TimeDateStamp");

                // (f) Drifted SizeOfImage with valid TimeDateStamp + prologue -> Unsupported
                write_synthetic_pe64(base, mts::target_const::kV314TimeDateStamp, mts::target_const::kV314SizeOfImage + 0x1000u);
                mts::TargetBuildInfo bad_sz = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(bad_sz.target == mts::StellarisTarget::Unsupported,
                      "detect_stellaris_target rejects v3.14 image with drifted SizeOfImage");
            }
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    // 4. Synthetic v4.6.2 (9281) virtual image: symmetric 3-factor gate
    //    (TimeDateStamp == 0x6B12A621, SizeOfImage == 0x03A68000, AdvanceTick @ 0x002ee290)
    {
        constexpr size_t kV462ReserveBytes = mts::target_const::kV462SizeOfImage + 0x2000u;
        void* mem = VirtualAlloc(nullptr, kV462ReserveBytes, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(mem != nullptr, "VirtualAlloc MEM_RESERVE for synthetic v4.6.2 image");
        if (mem) {
            void* hdr_page = VirtualAlloc(mem, 0x1000, MEM_COMMIT, PAGE_READWRITE);
            CHECK(hdr_page != nullptr, "VirtualAlloc commit v4.6.2 PE header page");

            auto* base = static_cast<uint8_t*>(mem);
            write_synthetic_pe64(base, mts::target_const::kV462TimeDateStamp, mts::target_const::kV462SizeOfImage);

            // (a) Before committing 0x002ee290, VirtualQuery guard MUST prevent AV and return Unsupported
            mts::TargetBuildInfo unmapped = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
            CHECK(unmapped.target == mts::StellarisTarget::Unsupported,
                  "detect_stellaris_target safely avoids unmapped 0x002ee290 page");

            // Commit page containing 0x002ee290
            void* sig_page = VirtualAlloc(base + (mts::target_const::kV462AdvanceTickRva & ~0xFFFull),
                                          0x1000, MEM_COMMIT, PAGE_READWRITE);
            CHECK(sig_page != nullptr, "VirtualAlloc commit v4.6.2 AdvanceTick signature page");
            if (sig_page) {
                // (b) Wrong AdvanceTick prologue bytes -> Unsupported
                std::memset(base + mts::target_const::kV462AdvanceTickRva, 0x90, 12);
                mts::TargetBuildInfo wrong_sig = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(wrong_sig.target == mts::StellarisTarget::Unsupported,
                      "detect_stellaris_target rejects wrong v4.6.2 AdvanceTick prologue");

                // Write exact v4.6.2 12-byte prologue
                std::memcpy(base + mts::target_const::kV462AdvanceTickRva,
                            mts::target_const::kV462AdvanceTickSig,
                            sizeof(mts::target_const::kV462AdvanceTickSig));

                // (c) PAGE_GUARD on AdvanceTick page -> safely rejected without guard fault
                DWORD old_prot = 0;
                if (VirtualProtect(sig_page, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old_prot)) {
                    mts::TargetBuildInfo guarded = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                    CHECK(guarded.target == mts::StellarisTarget::Unsupported,
                          "detect_stellaris_target safely rejects PAGE_GUARD v4.6.2 AdvanceTick page");
                    VirtualProtect(sig_page, 0x1000, PAGE_READWRITE, &old_prot);
                }

                // (d) Exact (TimeDateStamp, SizeOfImage, AdvanceTickSig) -> V462_9281
                mts::TargetBuildInfo v462 = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(v462.target == mts::StellarisTarget::V462_9281 &&
                      v462.time_date_stamp == mts::target_const::kV462TimeDateStamp &&
                      v462.size_of_image == mts::target_const::kV462SizeOfImage &&
                      std::strcmp(v462.label, "Corona Borealis v4.6.2 (9281)") == 0,
                      "detect_stellaris_target identifies exact Corona Borealis v4.6.2 (9281)");

                // (e) Drifted / bogus TimeDateStamp (e.g. 0x69999999u) with exact SizeOfImage + prologue -> Unsupported
                write_synthetic_pe64(base, 0x69999999u, mts::target_const::kV462SizeOfImage);
                mts::TargetBuildInfo bad_ts = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(bad_ts.target == mts::StellarisTarget::Unsupported,
                      "detect_stellaris_target rejects v4.6.2 image with drifted TimeDateStamp (0x69999999)");

                // (f) Drifted SizeOfImage (> 0x03500000u, e.g. 0x03600000u and +0x1000u) with exact TimeDateStamp + prologue -> Unsupported
                write_synthetic_pe64(base, mts::target_const::kV462TimeDateStamp, 0x03600000u);
                mts::TargetBuildInfo bad_sz_old = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                write_synthetic_pe64(base, mts::target_const::kV462TimeDateStamp, mts::target_const::kV462SizeOfImage + 0x1000u);
                mts::TargetBuildInfo bad_sz_plus = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(bad_sz_old.target == mts::StellarisTarget::Unsupported &&
                      bad_sz_plus.target == mts::StellarisTarget::Unsupported,
                      "detect_stellaris_target rejects v4.6.2 image with non-exact SizeOfImage");
            }
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    // 5. Inspect kStellarisHooksV314 table invariants
    {
        size_t hook_count = 0;
        const mts::HookSpec* hooks = mts::v314::get_probe_hooks(&hook_count);
        CHECK(hooks != nullptr && hook_count >= 20 && hook_count <= mts::kMaxHooks,
              "kStellarisHooksV314 table has valid 20..32 entries");
        if (hooks && hook_count > 0) {
            CHECK(std::strcmp(hooks[0].name, "AdvanceTick") == 0 &&
                  hooks[0].rva == mts::target_const::kV314AdvanceTickRva &&
                  (hooks[0].flags & mts::kHookFlagAdvanceTick) != 0,
                  "kStellarisHooksV314[0] is AdvanceTick (0x00165e10) with kHookFlagAdvanceTick");

            bool has_monthly = false;
            bool has_submit  = false;
            int  inner_count = 0;
            bool all_12b     = true;
            for (size_t i = 0; i < hook_count; ++i) {
                if (hooks[i].flags & mts::kHookFlagMonthlyUpdate) has_monthly = true;
                if (hooks[i].flags & mts::kHookFlagSubmitBatchTask) has_submit = true;
                if (hooks[i].flags & mts::kHookFlagInner) ++inner_count;
                if (hooks[i].expected_sig_len != 12) all_12b = false;
            }
            CHECK(has_monthly && has_submit && inner_count == 5 && all_12b,
                  "kStellarisHooksV314 has MonthlyUpdate, SubmitBatchTask, 5 inner hooks, and 12B signatures");
        }
    }

    // 6. Test v3.14 CGameState layout in probe.cpp with synthetic v3.14 game_state
    {
        mts::probe_test_clear_all();
        mts::ProbeConfig cfg{};
        cfg.exe_base             = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
        cfg.is_stellaris_exe     = false;
        cfg.target_build         = mts::StellarisTarget::V314_B9C5;
        cfg.allow_gamestate_read = true;
        cfg.enable_profiling     = true;
        cfg.only_perf_run        = true;
        cfg.skip_inner_hooks     = false;
        wcscpy_s(cfg.out_json_path, L"build\\w_scaffold\\selftest_v314_probe.json");
        wcscpy_s(cfg.log_path,      L"build\\w_scaffold\\selftest_v314_probe.log");

        CHECK(mts::probe_core_init(cfg), "v3.14 probe_core_init succeeded");
        CHECK(mts::hook_engine_init(cfg.exe_base), "v3.14 hook_engine_init succeeded");

        // Build synthetic v3.14 CGameState + CGameStateImpl
        alignas(16) uint8_t fake_gs[0xB00] = {};
        alignas(16) uint8_t fake_impl[0xD00] = {};
        const uintptr_t impl_ptr = reinterpret_cast<uintptr_t>(fake_impl);
        std::memcpy(fake_gs + 0x838, &impl_ptr, sizeof(impl_ptr));

        const int32_t date_2450 = 0x029c55c0 + 2450 * 360 * 24;
        const int32_t v_fleets = 1120, v_ships = 31500, v_ctrys = 28, v_sys = 1000, v_cols = 340, v_pops = 19500, v_combats = 7;
        std::memcpy(fake_gs + 0x0a8, &date_2450, 4);
        std::memcpy(fake_gs + 0x4b4, &v_fleets,  4);
        std::memcpy(fake_gs + 0x4fc, &v_ships,   4);
        std::memcpy(fake_gs + 0x514, &v_ctrys,   4);
        std::memcpy(fake_gs + 0x544, &v_sys,     4);
        std::memcpy(fake_gs + 0x44c, &v_cols,    4);
        std::memcpy(fake_gs + 0x5dc, &v_pops,    4);
        std::memcpy(fake_impl + 0xc7c, &v_combats, 4);
        fake_gs[0xa24] = 1; // perf_active = 1

        mts::HookStatus st = mts::HookStatus::InvalidArg;
        int id = mts::probe_register_and_install_hook(
            "AdvanceTick", 0x00165e10, reinterpret_cast<uintptr_t>(&fn_v314_advance_tick),
            mts::kHookFlagAdvanceTick, nullptr, 0, &st);
        CHECK(st == mts::HookStatus::Ok && id >= 0, "Install synthetic v3.14 AdvanceTick hook");
        fn_v314_advance_tick(fake_gs);

        mts::GalaxyEntitySnapshot snap = mts::probe_get_galaxy_snapshot();
        CHECK(snap.valid &&
              snap.game_year == 2450 &&
              snap.systems == 1000 &&
              snap.countries == 28 &&
              snap.colonies == 340 &&
              snap.pop_groups == 19500 &&
              snap.fleets == 1120 &&
              snap.ships == 31500 &&
              snap.combats == 7,
              "v3.14 probe CGameState snapshot reads exact v3.14 offsets");

        mts::probe_core_shutdown(false);
    }

    // 7. Optional live read-only PE checks against installed Stellaris v3.14 & v4.6.2 (CI skip-safe)
    {
        auto is_matching_pe_on_disk = [](const char* path, uint32_t expected_ts) -> bool {
            if (!path || !path[0]) return false;
            std::ifstream f(path, std::ios::binary);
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
                   nt.FileHeader.TimeDateStamp == expected_ts;
        };

        auto resolve_live_exe = [&](const char* env_var,
                                    uint32_t expected_ts,
                                    const char* cand1,
                                    const char* cand2,
                                    std::string* out_path) -> bool {
            char env_buf[1024]{};
            const DWORD env_len = GetEnvironmentVariableA(env_var, env_buf, sizeof(env_buf));
            if (env_len > 0 && env_len < sizeof(env_buf)) {
                if (_stricmp(env_buf, "NONE") == 0 || _stricmp(env_buf, "0") == 0 || _stricmp(env_buf, "SKIP") == 0) {
                    return false;
                }
                if (is_matching_pe_on_disk(env_buf, expected_ts)) {
                    *out_path = env_buf;
                    return true;
                }
                return false;
            }
            if (is_matching_pe_on_disk(cand1, expected_ts)) {
                *out_path = cand1;
                return true;
            }
            if (is_matching_pe_on_disk(cand2, expected_ts)) {
                *out_path = cand2;
                return true;
            }
            return false;
        };

        auto detect_sparse_on_disk_pe = [](std::ifstream& f,
                                           const std::vector<uint8_t>& hdr,
                                           uint32_t adv_rva) -> mts::TargetBuildInfo {
            mts::TargetBuildInfo res{};
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr.data());
            const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr.data() + dos->e_lfanew);
            const uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
            if (img_sz < adv_rva + 16u) return res;

            void* mem = VirtualAlloc(nullptr, static_cast<size_t>(img_sz) + 0x2000u, MEM_RESERVE, PAGE_NOACCESS);
            if (!mem) return res;
            auto* base = static_cast<uint8_t*>(mem);
            if (VirtualAlloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE)) {
                std::memcpy(base, hdr.data(), 0x1000);
                const uint32_t page_rva = adv_rva & ~0xFFFu;
                if (VirtualAlloc(base + page_rva, 0x2000, MEM_COMMIT, PAGE_READWRITE)) {
                    const auto* secs = IMAGE_FIRST_SECTION(nt);
                    const uint16_t nsec = nt->FileHeader.NumberOfSections;
                    for (uint16_t s = 0; s < nsec; ++s) {
                        const uint32_t va = secs[s].VirtualAddress;
                        const uint32_t sz = secs[s].SizeOfRawData;
                        if (adv_rva >= va && adv_rva + 12u <= va + sz) {
                            f.clear();
                            f.seekg(secs[s].PointerToRawData + (adv_rva - va), std::ios::beg);
                            f.read(reinterpret_cast<char*>(base + adv_rva), 12);
                            break;
                        }
                    }
                }
                res = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
            }
            VirtualFree(mem, 0, MEM_RELEASE);
            return res;
        };

        std::string v314_path;
        if (!resolve_live_exe("STELLARIS_V314_EXE",
                              mts::target_const::kV314TimeDateStamp,
                              "D:\\SteamLibrary\\steamapps\\common\\Stellaris_3.14\\stellaris.exe",
                              "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
                              &v314_path)) {
            std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live v3.14 PE check\n");
        } else {
            std::ifstream f(v314_path.c_str(), std::ios::binary);
            std::vector<uint8_t> hdr(4096, 0);
            f.read(reinterpret_cast<char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
            const mts::TargetBuildInfo live_v314 =
                detect_sparse_on_disk_pe(f, hdr, mts::target_const::kV314AdvanceTickRva);
            CHECK(live_v314.target == mts::StellarisTarget::V314_B9C5 &&
                  live_v314.time_date_stamp == mts::target_const::kV314TimeDateStamp &&
                  live_v314.size_of_image == mts::target_const::kV314SizeOfImage,
                  "detect_stellaris_target identifies live on-disk Stellaris v3.14 PE + AdvanceTick prologue");

            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr.data());
            const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr.data() + dos->e_lfanew);
            const auto* secs = IMAGE_FIRST_SECTION(nt);
            const uint16_t nsec = nt->FileHeader.NumberOfSections;

            size_t hook_count = 0;
            const mts::HookSpec* hooks = mts::v314::get_probe_hooks(&hook_count);
            bool all_sigs_match = (hooks != nullptr && hook_count == 23u);
            for (size_t i = 0; all_sigs_match && i < hook_count; ++i) {
                const uint32_t rva = hooks[i].rva;
                bool matched = false;
                for (uint16_t s = 0; s < nsec; ++s) {
                    const uint32_t va = secs[s].VirtualAddress;
                    const uint32_t sz = secs[s].SizeOfRawData;
                    if (rva >= va && rva + 12u <= va + sz) {
                        uint8_t actual[12]{};
                        f.clear();
                        f.seekg(secs[s].PointerToRawData + (rva - va), std::ios::beg);
                        f.read(reinterpret_cast<char*>(actual), 12);
                        matched = static_cast<bool>(f) && (std::memcmp(actual, hooks[i].expected_sig, 12) == 0);
                        break;
                    }
                }
                if (!matched) all_sigs_match = false;
            }
            CHECK(all_sigs_match, "All 23 kStellarisHooksV314 12B signatures match live on-disk v3.14 stellaris.exe");
        }

        std::string v462_path;
        if (!resolve_live_exe("STELLARIS_V462_EXE",
                              mts::target_const::kV462TimeDateStamp,
                              "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
                              "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
                              &v462_path)) {
            std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live v4.6.2 PE check\n");
        } else {
            std::ifstream f(v462_path.c_str(), std::ios::binary);
            std::vector<uint8_t> hdr(4096, 0);
            f.read(reinterpret_cast<char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
            const mts::TargetBuildInfo live_v462 =
                detect_sparse_on_disk_pe(f, hdr, mts::target_const::kV462AdvanceTickRva);
            CHECK(live_v462.target == mts::StellarisTarget::V462_9281 &&
                  live_v462.time_date_stamp == mts::target_const::kV462TimeDateStamp &&
                  live_v462.size_of_image == mts::target_const::kV462SizeOfImage,
                  "detect_stellaris_target identifies live on-disk Stellaris v4.6.2 PE + AdvanceTick prologue");
        }
    }

    std::printf("\n=== Target Detect Self-Test Summary: %d failure(s) ===\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
