#ifdef _WIN32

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

    // 1. Null / invalid pointer safety
    {
        mts::TargetBuildInfo null_info = mts::detect_stellaris_target(0);
        CHECK(null_info.target == mts::StellarisTarget::Unsupported &&
              null_info.time_date_stamp == 0 &&
              null_info.size_of_image == 0,
              "detect_stellaris_target(0) safely returns Unsupported");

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

    // 3. Synthetic v3.14 PE header
    {
        std::vector<uint8_t> pe_buf(4096, 0);
        write_synthetic_pe64(pe_buf.data(), 0x67e6baf7u, 0x03011000u);
        mts::TargetBuildInfo v314 = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(pe_buf.data()));
        CHECK(v314.target == mts::StellarisTarget::V314_B9C5 &&
              v314.time_date_stamp == 0x67e6baf7u &&
              v314.size_of_image == 0x03011000u &&
              std::strcmp(v314.label, "Circinus v3.14.1592653 (b9c5)") == 0,
              "detect_stellaris_target identifies synthetic Circinus v3.14.1592653 (b9c5)");

        // Mismatched SizeOfImage with v3.14 timestamp must be Unsupported
        write_synthetic_pe64(pe_buf.data(), 0x67e6baf7u, 0x03012000u);
        mts::TargetBuildInfo bad_sz = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(pe_buf.data()));
        CHECK(bad_sz.target == mts::StellarisTarget::Unsupported,
              "detect_stellaris_target rejects v3.14 timestamp with wrong SizeOfImage");
    }

    // 4. Synthetic v4.6.2 virtual image (with AdvanceTick prologue at RVA 0x002ee290)
    {
        constexpr size_t kV462SimSize = 0x03600000u;
        void* mem = VirtualAlloc(nullptr, kV462SimSize, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(mem != nullptr, "VirtualAlloc MEM_RESERVE for synthetic v4.6.2 image");
        if (mem) {
            void* hdr_page = VirtualAlloc(mem, 0x1000, MEM_COMMIT, PAGE_READWRITE);
            CHECK(hdr_page != nullptr, "VirtualAlloc commit PE header page");

            auto* base = static_cast<uint8_t*>(mem);
            write_synthetic_pe64(base, 0x69999999u, static_cast<uint32_t>(kV462SimSize));

            // Before committing 0x002ee290, VirtualQuery guard MUST prevent AV and return Unsupported
            mts::TargetBuildInfo unmapped = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
            CHECK(unmapped.target == mts::StellarisTarget::Unsupported,
                  "detect_stellaris_target safely avoids unmapped 0x002ee290 page");

            // Commit page containing 0x002ee290 and write wrong bytes -> Unsupported
            void* sig_page = VirtualAlloc(base + (mts::target_const::kV462AdvanceTickRva & ~0xFFFull),
                                          0x1000, MEM_COMMIT, PAGE_READWRITE);
            CHECK(sig_page != nullptr, "VirtualAlloc commit AdvanceTick signature page");
            if (sig_page) {
                std::memset(base + mts::target_const::kV462AdvanceTickRva, 0x90, 12);
                mts::TargetBuildInfo wrong_sig = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(wrong_sig.target == mts::StellarisTarget::Unsupported,
                      "detect_stellaris_target rejects wrong v4.6.2 AdvanceTick prologue");

                // Write exact v4.6.2 12-byte prologue -> V462_9281
                std::memcpy(base + mts::target_const::kV462AdvanceTickRva,
                            mts::target_const::kV462AdvanceTickSig,
                            sizeof(mts::target_const::kV462AdvanceTickSig));
                mts::TargetBuildInfo v462 = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(base));
                CHECK(v462.target == mts::StellarisTarget::V462_9281 &&
                      std::strcmp(v462.label, "Corona Borealis v4.6.2 (9281)") == 0,
                      "detect_stellaris_target identifies synthetic Corona Borealis v4.6.2 (9281)");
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

    // 7. Optional live read-only PE check against installed Stellaris v3.14 (Stellaris_3.14 first, CI skip-safe)
    {
        auto is_v314_pe_on_disk = [](const char* path) -> bool {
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
                   nt.FileHeader.TimeDateStamp == 0x67e6baf7u;
        };

        auto resolve_v314_exe = [&](std::string* out_path) -> bool {
            char env_buf[1024]{};
            const DWORD env_len = GetEnvironmentVariableA("STELLARIS_V314_EXE", env_buf, sizeof(env_buf));
            if (env_len > 0 && env_len < sizeof(env_buf)) {
                if (_stricmp(env_buf, "NONE") == 0 || _stricmp(env_buf, "0") == 0 || _stricmp(env_buf, "SKIP") == 0) {
                    return false;
                }
                if (is_v314_pe_on_disk(env_buf)) {
                    *out_path = env_buf;
                    return true;
                }
                return false;
            }
            constexpr const char* kV314DirExe = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_3.14\\stellaris.exe";
            constexpr const char* kDefDirExe  = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
            if (is_v314_pe_on_disk(kV314DirExe)) {
                *out_path = kV314DirExe;
                return true;
            }
            if (is_v314_pe_on_disk(kDefDirExe)) {
                *out_path = kDefDirExe;
                return true;
            }
            return false;
        };

        std::string v314_path;
        if (!resolve_v314_exe(&v314_path)) {
            std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live PE check\n");
        } else {
            std::ifstream f(v314_path.c_str(), std::ios::binary);
            std::vector<uint8_t> hdr(4096, 0);
            f.read(reinterpret_cast<char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
            const mts::TargetBuildInfo live_v314 =
                mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(hdr.data()));
            CHECK(live_v314.target == mts::StellarisTarget::V314_B9C5 &&
                  live_v314.time_date_stamp == 0x67e6baf7u &&
                  live_v314.size_of_image == 0x03011000u,
                  "detect_stellaris_target identifies live on-disk Stellaris v3.14 PE header");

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
    }

    std::printf("\n=== Target Detect Self-Test Summary: %d failure(s) ===\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}

#else // __APPLE__ ARM64

#include "../src/target_detect.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mach-o/dyld.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <mach/machine.h>
#include <string>
#include <vector>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
        ++g_failures; \
    } else { \
        std::printf("[PASS] %s\n", (msg)); \
    } \
} while (0)

static void write_synthetic_macho(
    std::vector<uint8_t>& buf,
    cpu_subtype_t         subtype,
    const uint8_t*        uuid16,
    uint64_t              text_vmsize,
    bool                  write_distmatrix_sig)
{
    buf.assign(0x00600000u, 0u);
    auto* mh = reinterpret_cast<struct mach_header_64*>(buf.data());
    mh->magic      = MH_MAGIC_64;
    mh->cputype    = CPU_TYPE_ARM64;
    mh->cpusubtype = subtype;
    mh->filetype   = MH_EXECUTE;
    mh->ncmds      = 2;
    mh->sizeofcmds = sizeof(struct uuid_command) + sizeof(struct segment_command_64);

    size_t pos = sizeof(struct mach_header_64);
    auto* uc = reinterpret_cast<struct uuid_command*>(buf.data() + pos);
    uc->cmd     = LC_UUID;
    uc->cmdsize = sizeof(struct uuid_command);
    std::memcpy(uc->uuid, uuid16, 16);
    pos += sizeof(struct uuid_command);

    auto* sc = reinterpret_cast<struct segment_command_64*>(buf.data() + pos);
    sc->cmd     = LC_SEGMENT_64;
    sc->cmdsize = sizeof(struct segment_command_64);
    std::memcpy(sc->segname, "__TEXT\0\0\0\0\0\0\0\0\0\0", 16);
    sc->vmaddr  = 0x100000000ULL;
    sc->vmsize  = text_vmsize;

    if (write_distmatrix_sig) {
        std::memcpy(buf.data() + mts::target_const::kV452MacosDistMatrixOff,
                    mts::target_const::kV452MacosDistMatrixSig,
                    sizeof(mts::target_const::kV452MacosDistMatrixSig));
    }
}

int main() {
    std::printf("=== stellaris_mt macOS ARM64 Target Detect Self-Test ===\n");

    // 1. Null and non-Mach-O safety
    CHECK(mts::detect_stellaris_target(0).target == mts::StellarisTarget::Unsupported,
          "detect_stellaris_target(0) safely returns Unsupported");

    std::vector<uint8_t> junk(4096, 0xCC);
    CHECK(mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(junk.data())).target ==
              mts::StellarisTarget::Unsupported,
          "detect_stellaris_target rejects non-Mach-O buffer");

    // 2. Host test binary is Unsupported
    const uintptr_t self_base = reinterpret_cast<uintptr_t>(_dyld_get_image_header(0));
    const mts::TargetBuildInfo self_info = mts::detect_stellaris_target(self_base);
    CHECK(self_info.target == mts::StellarisTarget::Unsupported && self_info.text_vmsize > 0,
          "detect_stellaris_target classifies test_target_detect as Unsupported");

    // 3. Synthetic Cygnus v4.5.2 Mach-O header matching invariants
    std::vector<uint8_t> syn;
    write_synthetic_macho(syn, CPU_SUBTYPE_ARM64_ALL, mts::target_const::kV452MacosUuid,
                          mts::target_const::kV452MacosTextVmSize, true);
    const mts::TargetBuildInfo ok_info = mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(syn.data()));
    CHECK(ok_info.target == mts::StellarisTarget::V452_9776_MACOS &&
          std::strcmp(ok_info.label, "Cygnus v4.5.2 (9776) macOS ARM64") == 0,
          "detect_stellaris_target identifies synthetic Cygnus v4.5.2 ARM64 Mach-O");

    // 4. Hard gate on CPU_SUBTYPE_ARM64E even with matching UUID & sig
    write_synthetic_macho(syn, CPU_SUBTYPE_ARM64E, mts::target_const::kV452MacosUuid,
                          mts::target_const::kV452MacosTextVmSize, true);
    CHECK(mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(syn.data())).target ==
              mts::StellarisTarget::Unsupported,
          "detect_stellaris_target rejects CPU_SUBTYPE_ARM64E");

    // 5. Hard gate on UUID mismatch & signature mismatch
    uint8_t bad_uuid[16]{};
    std::memcpy(bad_uuid, mts::target_const::kV452MacosUuid, 16);
    bad_uuid[15] ^= 0xFFu;
    write_synthetic_macho(syn, CPU_SUBTYPE_ARM64_ALL, bad_uuid,
                          mts::target_const::kV452MacosTextVmSize, true);
    CHECK(mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(syn.data())).target ==
              mts::StellarisTarget::Unsupported,
          "detect_stellaris_target rejects mismatched LC_UUID");

    write_synthetic_macho(syn, CPU_SUBTYPE_ARM64_ALL, mts::target_const::kV452MacosUuid,
                          mts::target_const::kV452MacosTextVmSize, false);
    CHECK(mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(syn.data())).target ==
              mts::StellarisTarget::Unsupported,
          "detect_stellaris_target rejects missing BuildHyperlaneDistances signature");

    // 6. On-disk Steam stellaris.orig verification (arm64 FAT slice) if installed locally
    std::string steam_orig;
    if (const char* env_bin = std::getenv("MTS_TEST_STELLARIS_BIN"); env_bin && env_bin[0] != '\0') {
        steam_orig = env_bin;
    } else if (const char* home = std::getenv("HOME"); home && home[0] != '\0') {
        steam_orig = std::string(home) +
            "/Library/Application Support/Steam/steamapps/common/Stellaris/stellaris.app/Contents/MacOS/stellaris.orig";
    }
    std::ifstream sf;
    if (!steam_orig.empty()) {
        sf.open(steam_orig, std::ios::binary);
    }
    if (!sf) {
        std::printf("  [SKIP] stellaris.orig not found on disk\n");
    } else {
        std::vector<uint8_t> head(8192, 0);
        sf.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head.size()));
        const auto* fh = reinterpret_cast<const struct fat_header*>(head.data());
        auto bswap32 = [](uint32_t v) -> uint32_t {
            return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | ((v >> 24) & 0xFFu);
        };
        uint64_t arm64_off = 0;
        if (bswap32(fh->magic) == FAT_MAGIC) {
            const uint32_t nfat = bswap32(fh->nfat_arch);
            const auto* archs = reinterpret_cast<const struct fat_arch*>(head.data() + sizeof(struct fat_header));
            for (uint32_t i = 0; i < nfat; ++i) {
                if (static_cast<cpu_type_t>(bswap32(static_cast<uint32_t>(archs[i].cputype))) == CPU_TYPE_ARM64) {
                    arm64_off = bswap32(archs[i].offset);
                    break;
                }
            }
        }
        std::vector<uint8_t> text_img(0x00600000u, 0u);
        sf.clear();
        sf.seekg(static_cast<std::streamoff>(arm64_off), std::ios::beg);
        sf.read(reinterpret_cast<char*>(text_img.data()), static_cast<std::streamsize>(text_img.size()));
        const mts::TargetBuildInfo disk_info =
            mts::detect_stellaris_target(reinterpret_cast<uintptr_t>(text_img.data()));
        CHECK(disk_info.target == mts::StellarisTarget::V452_9776_MACOS,
              "detect_stellaris_target identifies local Steam stellaris.orig ARM64 slice");
    }

    std::printf("\n=== Target Detect Self-Test Summary: %d failure(s) ===\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}

#endif // _WIN32 / __APPLE__

