#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "config.h"
#include "hook.h"
#include "opt_s9d_sys3d_render.h"

#include <immintrin.h>

#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <random>
#include <string>
#include <vector>
#include <windows.h>

namespace {

std::atomic<int> g_pass{ 0 };
std::atomic<int> g_fail{ 0 };

void check(bool cond, const char* msg) {
    if (cond) {
        g_pass.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_fail.fetch_add(1, std::memory_order_relaxed);
        std::printf("[FAIL] %s\n", msg);
    }
}

using namespace mts;
using namespace mts::s9;

// ============================================================================
// 1. Optional Live PE64 Prologue, .pdata & Stolen-Byte Verification (v4.6.2)
// ============================================================================
constexpr uint32_t kV462TimeDateStamp = 0x6B12A621u;

std::wstring discover_v462_exe() {
    wchar_t env_buf[MAX_PATH * 2]{};
    for (const wchar_t* ev : { L"STELLARIS_V462_EXE", L"STELLARIS_EXE" }) {
        DWORD n = GetEnvironmentVariableW(ev, env_buf, static_cast<DWORD>(std::size(env_buf)));
        if (n > 0 && n < std::size(env_buf)) {
            if (GetFileAttributesW(env_buf) != INVALID_FILE_ATTRIBUTES) {
                return std::wstring(env_buf);
            }
        }
    }

    const wchar_t* drives[]  = { L"C", L"D", L"E", L"F", L"G" };
    const wchar_t* roots[]   = {
        L"SteamLibrary\\steamapps\\common",
        L"Program Files (x86)\\Steam\\steamapps\\common",
        L"Program Files\\Steam\\steamapps\\common",
        L"Games\\Steam\\steamapps\\common",
    };
    const wchar_t* folders[] = { L"Stellaris_4.6.2", L"Stellaris" };

    for (const wchar_t* d : drives) {
        for (const wchar_t* r : roots) {
            for (const wchar_t* fn : folders) {
                std::wstring cand = std::wstring(d) + L":\\" + r + L"\\" + fn + L"\\stellaris.exe";
                if (GetFileAttributesW(cand.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    return cand;
                }
            }
        }
    }
    return L"";
}

const uint8_t* rva_to_file_ptr(
    const uint8_t*              base,
    size_t                      file_sz,
    const IMAGE_SECTION_HEADER* secs,
    uint16_t                    num_secs,
    uint32_t                    rva,
    size_t                      need_len)
{
    for (uint16_t i = 0; i < num_secs; ++i) {
        const uint32_t va  = secs[i].VirtualAddress;
        const uint32_t raw = secs[i].SizeOfRawData;
        if (rva >= va && rva < va + raw) {
            const size_t off = static_cast<size_t>(secs[i].PointerToRawData) + (rva - va);
            if (off + need_len <= file_sz) {
                return base + off;
            }
        }
    }
    return nullptr;
}

void test_live_pe64_signatures() {
    const S9DSys3dRenderVerifyEntry* entries = nullptr;
    const size_t num_entries = get_s9d_sys3d_render_verify_table(&entries);
    check(entries != nullptr && num_entries == 4u, "Verify table exposes 4 Stage 9D hook entries");

    // Check zero internal RVA overlap
    for (size_t i = 0; i < num_entries; ++i) {
        check(entries[i].expected_bytes != nullptr && entries[i].len == 12u,
              "VerifyEntry has mandatory 12-byte prologue signature");
        for (size_t j = i + 1; j < num_entries; ++j) {
            const uint32_t a0 = entries[i].rva;
            const uint32_t a1 = a0 + static_cast<uint32_t>(entries[i].len);
            const uint32_t b0 = entries[j].rva;
            const uint32_t b1 = b0 + static_cast<uint32_t>(entries[j].len);
            check(a1 <= b0 || b1 <= a0, "Zero byte-range overlap across Stage 9D hook entries");
        }
    }

    const std::wstring exe_path = discover_v462_exe();
    if (exe_path.empty()) {
        std::printf("  [SKIP] Local Stellaris v4.6.2 binary not present; skipping live PE64 image check\n");
        return;
    }

    HANDLE hf = CreateFileW(
        exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [SKIP] Could not open %ls\n", exe_path.c_str());
        return;
    }

    LARGE_INTEGER fsz{};
    GetFileSizeEx(hf, &fsz);
    std::vector<uint8_t> raw(static_cast<size_t>(fsz.QuadPart));
    DWORD rd = 0;
    const BOOL ok_rd = ReadFile(hf, raw.data(), static_cast<DWORD>(raw.size()), &rd, nullptr);
    CloseHandle(hf);
    if (!ok_rd || rd < 0x1000u) {
        std::printf("  [SKIP] Incomplete read of %ls\n", exe_path.c_str());
        return;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.TimeDateStamp != kV462TimeDateStamp) {
        std::printf("  [SKIP] Local stellaris.exe is not v4.6.2 (ts=0x%08x)\n",
                    nt->FileHeader.TimeDateStamp);
        return;
    }

    const auto* secs = IMAGE_FIRST_SECTION(nt);
    const uint16_t nsecs = nt->FileHeader.NumberOfSections;

    // Parse .pdata RUNTIME_FUNCTION directory
    const auto& pdata_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const uint8_t* pdata_ptr = rva_to_file_ptr(
        raw.data(), raw.size(), secs, nsecs, pdata_dd.VirtualAddress, pdata_dd.Size);
    check(pdata_ptr != nullptr, "PE64 .pdata exception directory mapped");

    for (size_t i = 0; i < num_entries; ++i) {
        const auto& e = entries[i];
        const uint8_t* code = rva_to_file_ptr(raw.data(), raw.size(), secs, nsecs, e.rva, 32u);
        check(code != nullptr, e.name);
        if (!code) continue;

        const bool sig_ok = (std::memcmp(code, e.expected_bytes, e.len) == 0);
        check(sig_ok, e.name);

        // Confirm exact .pdata BeginAddress entry
        bool found_pdata = false;
        if (pdata_ptr) {
            const size_t n_rf = pdata_dd.Size / 12u;
            for (size_t k = 0; k < n_rf; ++k) {
                uint32_t begin_rva = 0;
                std::memcpy(&begin_rva, pdata_ptr + k * 12u, sizeof(uint32_t));
                if (begin_rva == e.rva) {
                    found_pdata = true;
                    break;
                }
            }
        }
        check(found_pdata, "Hook RVA is a top-level .pdata BeginAddress entry");

        // Confirm >= 5 stolen bytes with zero short branches and zero returns via hook.cpp decoder
        size_t stolen = 0;
        bool bad_insn = false;
        while (stolen < 5u) {
            const DecodedInsn d = decode_x64_insn(code + stolen, 32u - stolen);
            if (!d.valid || d.len == 0u || d.is_short_br || d.is_ret) {
                bad_insn = true;
                break;
            }
            stolen += d.len;
        }
        check(!bad_insn && stolen >= 5u, "Prologue stolen bytes >= 5B with 0 short-branches / 0 rets");
    }
    std::printf("  [PASS] Verified all %zu Stage 9D hook prologues & .pdata entries against v4.6.2 PE64\n",
                num_entries);
}

// ============================================================================
// 2. Part A Pure Sub-Tick MidTickRender Deduplicator State-Machine Tests
// ============================================================================
void test_subtick_dedup_state_machine() {
    constexpr int64_t kFreq  = 10000000LL; // 10 MHz QPC (10,000 ticks = 1 ms)
    constexpr int64_t kMs    = kFreq / 1000LL;
    constexpr int64_t kGrace = 250LL * kMs;
    constexpr int64_t kFloor = 250LL * kMs;

    S9DSubtickDedupState st{};
    S9DSubtickDedupInput in{};
    in.grace_qpc       = kGrace;
    in.max_dedup_qpc   = kFloor;
    in.enabled         = true;
    in.window_active   = true;
    in.has_game_state  = true;
    in.has_idler       = true;
    in.exiting         = false;
    in.paused          = false;
    in.viewed_sys      = 125;
    in.subtick         = 1000u;
    in.has_frame_stamp = true;
    in.frame_stamp_bits= 0x3FF0000000000000ULL; // 1.0
    in.cam_vp[0]       = 1.0f;
    in.cam_vp[5]       = 1.0f;
    in.cam_vp[10]      = 1.0f;
    in.cam_vp[15]      = 1.0f;
    in.now_qpc         = 1000LL * kMs;

    S9DDedupReason reason{};

    // 1. Initial camera initialization triggers 250ms grace window
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedRestoreOrSysSwitch,
          "Initial entry initializes camera and allows render with grace window");

    in.now_qpc += 100LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedInputGraceWindow,
          "Within initial 250ms grace window, duplicate subtick polls are unthrottled");

    // Advance past initial 250ms grace window into steady-state 3D battle simulation
    in.now_qpc += 200LL * kMs; // now = 1300 ms (> 1250 ms grace)
    in.subtick = 1001u;

    // 2. Frame-stamp confirmation test: early <16.6ms pre-render poll does NOT consume allowance!
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "Subtick 1001 poll #1 (before MidTickRender executes) returns true");

    in.now_qpc += 5LL * kMs; // 5 ms later, frame_stamp_bits unchanged (no render happened yet!)
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "Subtick 1001 poll #2 (still unrendered, same frame_stamp) keeps returning true");

    // Simulate MidTickRender #1 completing (takes 110 ms and updates [gfx_master + 0xd8])
    in.now_qpc += 110LL * kMs;
    in.frame_stamp_bits = 0x3FF1C28F5C28F5C3ULL; // 1.11

    // 3. Duplicate MidTickRender polls inside the SAME frozen-coordinate subtick 1001 are suppressed!
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::SuppressedDuplicateSubtick,
          "Subtick 1001 poll #3 (after MidTickRender #1 completed) is SUPPRESSED");

    in.now_qpc += 40LL * kMs;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::SuppressedDuplicateSubtick,
          "Subtick 1001 poll #4 (+40ms, still <250ms floor) is SUPPRESSED");

    // 4. 250 ms (4 Hz) safety floor inside a multi-second modded daily sub-tick
    in.now_qpc += 220LL * kMs; // elapsed >= 250 ms since last_render_qpc!
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedSafetyFloor250Ms,
          "250ms safety floor allows >= 4 Hz UI refresh during long single subtick");

    // Simulate that safety-floor frame rendering
    in.now_qpc += 90LL * kMs;
    in.frame_stamp_bits = 0x3FF4000000000000ULL;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::SuppressedDuplicateSubtick,
          "Post-safety-floor duplicate poll within next 250ms window is suppressed again");

    // 5. Sub-tick advance (1001 -> 1002) immediately allows 1 crisp frame for new coordinates!
    in.subtick = 1002u;
    in.now_qpc += 20LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "Advancing subtick 1001 -> 1002 immediately allows MidTickRender #1");

    in.frame_stamp_bits = 0x3FF6000000000000ULL;
    in.now_qpc += 80LL * kMs;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason),
          "Duplicate MidTickRender inside subtick 1002 is suppressed");

    // 6. Camera pan/zoom delta wakes 100% native FPS + 250ms grace window!
    in.cam_pos[2] += 15.0f; // user zoomed camera
    in.now_qpc += 10LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedCameraMoved,
          "Camera zoom/pan delta immediately wakes unthrottled MidTickRender");

    in.now_qpc += 120LL * kMs; // still inside 250ms camera grace, same subtick 1002!
    in.frame_stamp_bits = 0x3FF7000000000000ULL;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedInputGraceWindow,
          "250ms post-camera-move grace window allows full unthrottled FPS on same subtick");

    // After camera grace expires, subtick 1003 resumes deduplication
    in.now_qpc += 200LL * kMs;
    in.subtick = 1003u;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "After grace expires, subtick 1003 allows first render");
    in.frame_stamp_bits = 0x3FF8000000000000ULL;
    in.now_qpc += 50LL * kMs;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason),
          "After grace expires, subtick 1003 suppresses duplicate render");

    // 7. Live user mouse/keyboard input wake + grace
    in.user_input_active = true;
    in.now_qpc += 5LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedUserInput,
          "Live mouse/keyboard input wakes unthrottled FPS immediately");
    in.user_input_active = false;
    in.now_qpc += 100LL * kMs;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedInputGraceWindow,
          "Post-input 250ms grace keeps unthrottled FPS");

    // 8. Pause, Galaxy View (viewed_sys == -1), Exiting, Disabled
    in.now_qpc += 300LL * kMs;
    in.paused = true;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedPausedOrExiting,
          "Paused game always allows unthrottled rendering");
    in.paused = false;

    in.viewed_sys = -1;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedGalaxyView,
          "Galaxy View (viewed_sys == -1) always returns true from S9D");

    in.viewed_sys = 125;
    in.now_qpc += 300LL * kMs; // expire system-switch grace
    (void)s9d_eval_subtick_dedup_pure(in, st);
    in.now_qpc += 300LL * kMs;

    // 9. Mode without frame_stamp (has_frame_stamp == false)
    in.has_frame_stamp = false;
    in.subtick = 2000u;
    check(s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::AllowedFirstInSubtick,
          "No-frame-stamp mode allows first call on subtick 2000");
    in.now_qpc += 20LL * kMs;
    check(!s9d_eval_subtick_dedup_pure(in, st, &reason) &&
          reason == S9DDedupReason::SuppressedDuplicateSubtick,
          "No-frame-stamp mode suppresses second call on subtick 2000");
}

// ============================================================================
// 3. Live `s9d_should_allow_midtick_render()` Synthetic Arena & Lifecycle Test
// ============================================================================
void test_live_midtick_api_and_lifecycle() {
    // Reserve 56 MiB sparse region and commit ONLY the 4 KiB pages touched by S9D globals
    constexpr size_t kArenaSpan = 0x03400000u;
    auto* arena = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kArenaSpan, MEM_RESERVE, PAGE_READWRITE));
    check(arena != nullptr, "Reserved sparse synthetic exe_base arena");
    if (!arena) return;

    const uint32_t touch_rvas[] = {
        s9d_rva::kGameStatePtr,
        s9d_rva::kInGameIdlerPtr,
        s9d_rva::kGraphicsPtr,
        s9d_rva::kSdlVideoDevicePtr,
    };
    for (uint32_t r : touch_rvas) {
        void* p = VirtualAlloc(
            arena + (r & ~0xFFFu), 0x2000u, MEM_COMMIT, PAGE_READWRITE);
        check(p != nullptr, "Committed synthetic global page");
    }

    std::vector<uint8_t> fake_gs(0x400, 0u);
    std::vector<uint8_t> fake_idler(0xc00, 0u);
    std::vector<uint8_t> fake_gfx(0x100, 0u);
    std::vector<uint8_t> fake_gfx_master(0x100, 0u);

    fake_gfx[s9d_rva::kGraphicsActiveOff] = 1u;
    *reinterpret_cast<uint8_t**>(fake_idler.data() + s9d_rva::kIdlerGfxMasterCtxOff) =
        fake_gfx_master.data();
    *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff) = 125;
    fake_idler[s9d_rva::kIdlerGamePausedOff] = 0u;
    fake_idler[s9d_rva::kIdlerExitingOff]    = 0u;

    *reinterpret_cast<uint8_t**>(arena + s9d_rva::kGameStatePtr)   = fake_gs.data();
    *reinterpret_cast<uint8_t**>(arena + s9d_rva::kInGameIdlerPtr) = fake_idler.data();
    *reinterpret_cast<uint8_t**>(arena + s9d_rva::kGraphicsPtr)    = fake_gfx.data();

    // Test 1: MTS_OPT_S9D_SYS3D_RENDER=0 disabled contract
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", L"0");
    MtContext ctx{};
    ctx.exe_base = 0; // no binary detours needed for pure Part A + lifecycle test
    OptModuleResult r_off = init_s9d_sys3d_render(ctx);
    check(!r_off.enabled && !r_off.installed && r_off.hooks_ok == 0u,
          "MTS_OPT_S9D_SYS3D_RENDER=0 disables module cleanly");
    check(s9d_should_allow_midtick_render(),
          "Disabled S9D always returns true from s9d_should_allow_midtick_render()");

    char jbuf[4096]{};
    size_t jpos = 0;
    append_s9d_sys3d_render_json(jbuf, sizeof(jbuf), &jpos);
    check(std::string(jbuf, jpos) == "{\"enabled\": false}",
          "Disabled S9D JSON emits {\"enabled\": false}");

    // Test 2: Enabled with 0ms input grace so steady-state sub-tick dedup engages immediately
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", L"0");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", L"0");
    SetEnvironmentVariableW(L"MTS_S9D_INPUT_GRACE_MS", L"0");
    SetEnvironmentVariableW(L"MTS_S9D_MAX_DEDUP_MS", L"250");

    ctx.exe_base = reinterpret_cast<uintptr_t>(arena);
    OptModuleResult r_on = init_s9d_sys3d_render(ctx);
    check(r_on.enabled && r_on.installed && r_on.hooks_failed == 0u,
          "S9D initializes Part A cleanly against synthetic arena");

    *reinterpret_cast<uint32_t*>(fake_gs.data() + s9d_rva::kGameStateSubTickOff) = 500u;
    *reinterpret_cast<uint64_t*>(fake_gfx_master.data() + s9d_rva::kGfxMasterLastRenderSecOff) = 100ULL;

    // 1st call initializes camera (grace=0ms -> no grace hold)
    check(s9d_should_allow_midtick_render(), "Call 1 initializes camera and allows render");
    // 2nd call on subtick 500 starts tracking subtick 500 (frame_stamp=100)
    check(s9d_should_allow_midtick_render(), "Call 2 allows first render of subtick 500");
    // Simulate MidTickRender updating frame_stamp 100 -> 101
    *reinterpret_cast<uint64_t*>(fake_gfx_master.data() + s9d_rva::kGfxMasterLastRenderSecOff) = 101ULL;
    // 3rd & 4th calls on same subtick 500 must be SUPPRESSED (4th hits 0.5ms RDTSC fast-path!)
    check(!s9d_should_allow_midtick_render(), "Call 3 suppresses duplicate MidTickRender on subtick 500");
    check(!s9d_should_allow_midtick_render(), "Call 4 hits RDTSC negative-decision cache and returns false");

    const S9DSys3dRenderStats st1 = get_s9d_sys3d_render_stats();
    check(st1.midtick_suppressed_dup == 2u && st1.midtick_rdtsc_fast_skips >= 1u,
          "RDTSC negative-decision fast path recorded skip telemetry");

    // Advance subtick 500 -> 501: immediately breaks RDTSC cache and allows!
    *reinterpret_cast<uint32_t*>(fake_gs.data() + s9d_rva::kGameStateSubTickOff) = 501u;
    check(s9d_should_allow_midtick_render(), "Subtick 501 immediately bypasses RDTSC cache and allows");

    // Valid standalone JSON check
    jpos = 0;
    std::memset(jbuf, 0, sizeof(jbuf));
    append_s9d_sys3d_render_json(jbuf, sizeof(jbuf), &jpos);
    const std::string jstr(jbuf, jpos);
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
          "append_s9d_sys3d_render_json emits valid balanced JSON object");

    shutdown_s9d_sys3d_render(false);
    check(s9d_should_allow_midtick_render(), "Post-shutdown s9d_should_allow_midtick_render returns true");

    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", nullptr);
    SetEnvironmentVariableW(L"MTS_S9D_INPUT_GRACE_MS", nullptr);
    SetEnvironmentVariableW(L"MTS_S9D_MAX_DEDUP_MS", nullptr);

    VirtualFree(arena, 0, MEM_RELEASE);
}

// ============================================================================
// 4. Part B1: Dying CTrailEffect (0xe50 = 3,664 B) O(N) Compaction Parity Test
// ============================================================================
constexpr float kTestFadeThresh = 0.03333333507180214f;

uint8_t __fastcall mock_trail_update_0x0151bee0(void* trail_p, void* /*ship_gfx*/, float dt_real) {
    auto* t = static_cast<uint8_t*>(trail_p);
    const float next_fade = dt_real + *reinterpret_cast<const float*>(t + 0xe0cu);
    *reinterpret_cast<float*>(t + 0xe0cu) = next_fade;
    *reinterpret_cast<float*>(t + 0xe10u) = dt_real + *reinterpret_cast<const float*>(t + 0xe10u);
    if (kTestFadeThresh >= next_fade) {
        return 1u;
    }
    *reinterpret_cast<float*>(t + 0xe0cu) = 0.0f;
    // Simulate alpha decay across active ring segments [tail_e18 .. head_e14)
    uint32_t tail = *reinterpret_cast<const uint32_t*>(t + 0xe18u);
    const uint32_t head = *reinterpret_cast<const uint32_t*>(t + 0xe14u);
    bool all_dead = true;
    for (uint32_t idx = tail; idx < head; ++idx) {
        float& alpha = *reinterpret_cast<float*>(t + 0xc00u + (idx & 0x7Fu) * 4u);
        alpha -= 0.25f * next_fade;
        if (0.0f >= alpha) {
            alpha = 0.0f;
            if (idx == tail) {
                ++tail;
            }
        } else {
            all_dead = false;
        }
    }
    *reinterpret_cast<uint32_t*>(t + 0xe18u) = tail;
    if (all_dead) {
        *reinterpret_cast<uint64_t*>(t + 0xe14u) = 0ULL;
        return 0u;
    }
    return 1u;
}

std::atomic<uint64_t> g_ref_trail_copies{ 0 };

void* __fastcall mock_trail_assign_0x0151bd80(void* dst_p, const void* src_p) {
    // Exact 0x000..0xe33 copy matching 0x0151bd80 disassembly!
    std::memmove(dst_p, src_p, 0xe34u);
    return dst_p;
}

void* __fastcall ref_trail_assign_0x0151bd80(void* dst_p, const void* src_p) {
    g_ref_trail_copies.fetch_add(1u, std::memory_order_relaxed);
    std::memmove(dst_p, src_p, 0xe34u);
    return dst_p;
}

int32_t vanilla_dying_trails_loop(uint8_t* data, int32_t count, float dt_real) {
    int32_t edi = count;
    for (int32_t ebx = 0; ebx < edi; ++ebx) {
        uint8_t* el = data + static_cast<size_t>(ebx) * s9d_rva::kTrailEffectStride;
        if (mock_trail_update_0x0151bee0(el, nullptr, dt_real) == 0u) {
            // Exact 0x010b7ee0 RemoveAtSwap: copies data[edi - 1] into data[ebx]
            uint8_t* last = data + static_cast<size_t>(edi - 1) * s9d_rva::kTrailEffectStride;
            ref_trail_assign_0x0151bd80(el, last);
            --ebx;
            --edi;
        }
    }
    return edi;
}

void test_dying_trail_compaction_equivalence() {
    std::mt19937 rng(0x59D03664u);
    bool all_exact = true;
    uint64_t total_fast_copies = 0;
    uint64_t total_inline_hits = 0;
    g_ref_trail_copies.store(0u);

    for (int trial = 0; trial < 200; ++trial) {
        int32_t n = 0;
        if (trial == 0) n = 0;
        else if (trial == 1) n = 1;
        else if (trial == 2) n = 256; // 100% expire burst!
        else n = static_cast<int32_t>(rng() % 96u) + 1;

        const float dt_real = (trial % 4 == 0) ? 0.008f : ((trial % 4 == 1) ? 0.0f : 0.050f);

        std::vector<uint8_t> buf_ref(static_cast<size_t>(n > 0 ? n : 1) * s9d_rva::kTrailEffectStride, 0u);
        for (int32_t i = 0; i < n; ++i) {
            uint8_t* t = buf_ref.data() + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
            // Deterministic payload across all 3,664 bytes
            for (size_t b = 0; b < 0xc00u; b += 4u) {
                *reinterpret_cast<uint32_t*>(t + b) = static_cast<uint32_t>(i * 131u + b);
            }
            const bool expire_now = (trial == 2) || ((rng() % 3u) == 0u);
            *reinterpret_cast<float*>(t + 0xe0cu)    = expire_now ? 0.040f : ((rng() % 2u) ? 0.005f : 0.040f);
            *reinterpret_cast<float*>(t + 0xe10u)    = 0.012f * static_cast<float>(i + 1);
            *reinterpret_cast<uint32_t*>(t + 0xe18u) = 0u;
            *reinterpret_cast<uint32_t*>(t + 0xe14u) = 4u;
            for (uint32_t s = 0; s < 4u; ++s) {
                *reinterpret_cast<float*>(t + 0xc00u + s * 4u) = expire_now ? 0.001f : 0.90f;
            }
            *reinterpret_cast<uint32_t*>(t + 0xe30u) = static_cast<uint32_t>(100 + i);
        }
        std::vector<uint8_t> buf_fast = buf_ref;

        const int32_t cnt_ref = vanilla_dying_trails_loop(buf_ref.data(), n, dt_real);
        S9DDyingTrailMetrics m{};
        const int32_t cnt_fast = s9d_compact_dying_trails_pure(
            buf_fast.data(),
            n,
            dt_real,
            kTestFadeThresh,
            &mock_trail_update_0x0151bee0,
            &mock_trail_assign_0x0151bd80,
            &m);

        total_fast_copies += m.assign_copies;
        total_inline_hits += m.inline_timer_hits;

        if (cnt_ref != cnt_fast) {
            all_exact = false;
            break;
        }
        if (cnt_fast > 0) {
            const size_t active_bytes = static_cast<size_t>(cnt_fast) * s9d_rva::kTrailEffectStride;
            if (std::memcmp(buf_ref.data(), buf_fast.data(), active_bytes) != 0) {
                all_exact = false;
                break;
            }
        }
        if (trial == 2) {
            check(cnt_fast == 0 && m.assign_copies == 0u && m.copies_saved == 256u,
                  "256-trail simultaneous expiration burst executes 0 3.6KB copies (vs 256 in vanilla)");
        }
    }

    check(all_exact,
          "200/200 randomized 3,664-byte CTrailEffect compactions match vanilla bit-for-bit");
    check(total_fast_copies < g_ref_trail_copies.load() && total_inline_hits > 0u,
          "Dying-trail compactor saved redundant 3.6KB copies and hit 8-byte inline timer fast path");
}

// ============================================================================
// 5. Part B2: CShieldHitEffect (0xa0 = 160 B) O(N) Compaction & Ownership Test
// ============================================================================
std::atomic<int64_t> g_live_shield_subobjs{ 0 };
std::atomic<int64_t> g_shield_release_calls{ 0 };

struct MockShieldSubObj {
    void**   vtable = nullptr;
    uint32_t tag    = 0;
    bool     alive  = true;
};

void __fastcall mock_shield_subobj_vdelete(void* obj_p, uint32_t flags) {
    auto* sub = static_cast<MockShieldSubObj*>(obj_p);
    check(sub != nullptr && sub->alive && flags == 1u,
          "MockShieldSubObj virtual deleting destructor called once with flags==1");
    if (sub) {
        sub->alive = false;
        g_live_shield_subobjs.fetch_sub(1, std::memory_order_relaxed);
        delete sub;
    }
}

void* g_shield_subobj_vt[2] = {
    reinterpret_cast<void*>(&mock_shield_subobj_vdelete),
    nullptr
};

struct MockShieldHitArray {
    void*    vtable = nullptr; // +0x00
    uint8_t* data   = nullptr; // +0x08
    int32_t  cap    = 0;       // +0x10
    int32_t  size   = 0;       // +0x14
};
static_assert(sizeof(MockShieldHitArray) == 0x18, "CPdxArray header must be 0x18 bytes");

uint8_t __fastcall mock_shield_hit_update_0x0152ac10(
    void* hit_p,
    float dt_real,
    void* /*scene_gfx*/,
    void* /*ship_gfx*/)
{
    auto* h = static_cast<uint8_t*>(hit_p);
    if (h[0] == 0u) {
        return 0u;
    }
    float& age = *reinterpret_cast<float*>(h + 0x50u);
    age += dt_real;
    const float max_age = *reinterpret_cast<const float*>(h + 0x58u);
    return (age < max_age) ? 1u : 0u;
}

void __fastcall mock_shield_hit_release_0x0152a9d0(void* hit_p, void* /*scene_gfx*/) {
    auto* h = static_cast<uint8_t*>(hit_p);
    *reinterpret_cast<int32_t*>(h + 0x54u) = -1;
    g_shield_release_calls.fetch_add(1, std::memory_order_relaxed);
}

void* __fastcall mock_shield_hit_move_0x010b8010(void* dst_p, void* src_p) {
    auto* dst = static_cast<uint8_t*>(dst_p);
    auto* src = static_cast<uint8_t*>(src_p);
    dst[0] = src[0];
    // Exact +0x08 unique_ptr transfer semantics of 0x010b8010!
    void* stolen = *reinterpret_cast<void**>(src + 8u);
    *reinterpret_cast<void**>(src + 8u) = nullptr;
    void* old_dst = *reinterpret_cast<void**>(dst + 8u);
    if (old_dst != nullptr) {
        const auto* vt = *reinterpret_cast<const uintptr_t* const*>(old_dst);
        reinterpret_cast<void(__fastcall*)(void*, uint32_t)>(vt[0])(old_dst, 1u);
    }
    *reinterpret_cast<void**>(dst + 8u) = stolen;
    std::memmove(dst + 0x10u, src + 0x10u, s9d_rva::kShieldHitStride - 0x10u);
    return dst;
}

int32_t __fastcall mock_shield_hit_remove_range_0x010baab0(
    void*   arr_p,
    int32_t begin_idx,
    int32_t end_idx)
{
    auto* arr = static_cast<MockShieldHitArray*>(arr_p);
    const int32_t count = end_idx - begin_idx;
    if (count <= 0) return 0;
    const int32_t tail = arr->size - end_idx;
    for (int32_t k = 0; k < tail; ++k) {
        mock_shield_hit_move_0x010b8010(
            arr->data + static_cast<size_t>(begin_idx + k) * s9d_rva::kShieldHitStride,
            arr->data + static_cast<size_t>(end_idx + k) * s9d_rva::kShieldHitStride);
    }
    for (int32_t i = arr->size - count; i < arr->size; ++i) {
        void*& p = *reinterpret_cast<void**>(
            arr->data + static_cast<size_t>(i) * s9d_rva::kShieldHitStride + 8u);
        if (p != nullptr) {
            const auto* vt = *reinterpret_cast<const uintptr_t* const*>(p);
            reinterpret_cast<void(__fastcall*)(void*, uint32_t)>(vt[0])(p, 1u);
            p = nullptr;
        }
    }
    arr->size -= count;
    return count;
}

int32_t vanilla_shield_hits_loop(
    MockShieldHitArray& arr,
    bool                force_expire_all,
    float               dt_real,
    bool*               out_any_60)
{
    bool r15b = false;
    int32_t ecx = arr.size;
    for (int32_t ebx = 0; ebx < ecx; ++ebx) {
        uint8_t* r12 = arr.data + static_cast<size_t>(ebx) * s9d_rva::kShieldHitStride;
        if (r12[0x60u] != 0u) {
            r15b = true;
        }
        if (!force_expire_all &&
            mock_shield_hit_update_0x0152ac10(r12, dt_real, nullptr, nullptr) != 0u) {
            continue;
        }
        mock_shield_hit_release_0x0152a9d0(r12, nullptr);
        const int32_t last = arr.size - 1;
        mock_shield_hit_move_0x010b8010(
            arr.data + static_cast<size_t>(ebx) * s9d_rva::kShieldHitStride,
            arr.data + static_cast<size_t>(last) * s9d_rva::kShieldHitStride);
        if (arr.size > 0) {
            mock_shield_hit_remove_range_0x010baab0(&arr, arr.size - 1, arr.size);
        }
        --ebx;
        --ecx;
    }
    if (out_any_60) *out_any_60 = r15b;
    return arr.size;
}

void populate_shield_hit_vector(
    std::vector<uint8_t>& buf,
    int32_t               n,
    uint32_t              seed)
{
    std::mt19937 gen(seed);
    buf.assign(static_cast<size_t>(n > 0 ? n : 1) * s9d_rva::kShieldHitStride, 0u);
    for (int32_t i = 0; i < n; ++i) {
        uint8_t* h = buf.data() + static_cast<size_t>(i) * s9d_rva::kShieldHitStride;
        h[0] = ((gen() % 7u) == 0u) ? 0u : 1u;
        if ((gen() % 4u) != 0u) {
            auto* sub = new MockShieldSubObj{};
            sub->vtable = g_shield_subobj_vt;
            sub->tag    = static_cast<uint32_t>(0xA000 + i);
            *reinterpret_cast<void**>(h + 8u) = sub;
            g_live_shield_subobjs.fetch_add(1, std::memory_order_relaxed);
        }
        *reinterpret_cast<uint64_t*>(h + 0x10u) = 0x11110000ULL + static_cast<uint64_t>(i);
        *reinterpret_cast<float*>(h + 0x50u)    = static_cast<float>(gen() % 100u) * 0.01f;
        *reinterpret_cast<int32_t*>(h + 0x54u)  = i + 10;
        *reinterpret_cast<float*>(h + 0x58u)    = 0.55f;
        h[0x60u] = ((gen() % 5u) == 0u) ? 1u : 0u;
        *reinterpret_cast<uint64_t*>(h + 0x98u) = 0x99990000ULL + static_cast<uint64_t>(i);
    }
}

void cleanup_remaining_shield_hits(MockShieldHitArray& arr) {
    if (arr.size > 0) {
        mock_shield_hit_remove_range_0x010baab0(&arr, 0, arr.size);
    }
}

void test_shield_hit_compaction_equivalence() {
    g_live_shield_subobjs.store(0);
    bool all_ok = true;
    uint64_t total_moves_saved = 0;

    for (int trial = 0; trial < 200; ++trial) {
        const int32_t n = (trial == 0) ? 0 : ((trial == 1) ? 1 : ((trial % 64) + 1));
        const bool force_expire = (trial % 9 == 0);
        const float dt = 0.05f;
        const uint32_t seed = static_cast<uint32_t>(0xC0FFEE00u + trial);

        std::vector<uint8_t> buf_ref, buf_fast;
        populate_shield_hit_vector(buf_ref,  n, seed);
        populate_shield_hit_vector(buf_fast, n, seed);

        MockShieldHitArray arr_ref{ nullptr, buf_ref.data(),  n, n };
        MockShieldHitArray arr_fast{ nullptr, buf_fast.data(), n, n };

        g_shield_release_calls.store(0);
        bool ref_any60 = false;
        const int32_t sz_ref = vanilla_shield_hits_loop(arr_ref, force_expire, dt, &ref_any60);
        const int64_t ref_rel = g_shield_release_calls.load();

        g_shield_release_calls.store(0);
        bool fast_any60 = false;
        S9DShieldHitMetrics hm{};
        const int32_t sz_fast = s9d_compact_shield_hits_pure(
            &arr_fast,
            arr_fast.data,
            n,
            force_expire,
            dt,
            nullptr,
            nullptr,
            &mock_shield_hit_update_0x0152ac10,
            &mock_shield_hit_release_0x0152a9d0,
            &mock_shield_hit_move_0x010b8010,
            &mock_shield_hit_remove_range_0x010baab0,
            &fast_any60,
            &hm);
        const int64_t fast_rel = g_shield_release_calls.load();
        total_moves_saved += hm.moves_saved;

        if (sz_ref != sz_fast || arr_fast.size != sz_ref ||
            ref_any60 != fast_any60 || ref_rel != fast_rel ||
            hm.batch_shrinks > 1u) {
            all_ok = false;
        } else {
            for (int32_t i = 0; i < sz_fast; ++i) {
                const uint8_t* a = buf_ref.data()  + static_cast<size_t>(i) * s9d_rva::kShieldHitStride;
                const uint8_t* b = buf_fast.data() + static_cast<size_t>(i) * s9d_rva::kShieldHitStride;
                if (a[0] != b[0] ||
                    std::memcmp(a + 0x10u, b + 0x10u, s9d_rva::kShieldHitStride - 0x10u) != 0) {
                    all_ok = false;
                    break;
                }
                const auto* sub_a = *reinterpret_cast<const MockShieldSubObj* const*>(a + 8u);
                const auto* sub_b = *reinterpret_cast<const MockShieldSubObj* const*>(b + 8u);
                if ((sub_a == nullptr) != (sub_b == nullptr) ||
                    (sub_a && (sub_a->tag != sub_b->tag || !sub_a->alive || !sub_b->alive))) {
                    all_ok = false;
                    break;
                }
            }
        }

        cleanup_remaining_shield_hits(arr_ref);
        cleanup_remaining_shield_hits(arr_fast);
    }

    check(all_ok,
          "200/200 randomized 160-byte CShieldHitEffect compactions match vanilla bit-for-bit");
    check(g_live_shield_subobjs.load() == 0,
          "Zero leaked and zero double-freed +0x08 owned CShieldHitEffect sub-objects");
    check(total_moves_saved > 0u,
          "Two-pointer CShieldHitEffect compactor elided redundant move-assignments");
}

// ============================================================================
// 6. Timestamp Window O(N) Single-Memmove Compaction Parity Test
// ============================================================================
void test_timestamp_window_compaction() {
    std::mt19937 rng(0x10B7790u);
    bool ok = true;
    for (int trial = 0; trial < 100; ++trial) {
        const int32_t n = (trial == 0) ? 0 : static_cast<int32_t>(rng() % 128u);
        std::vector<float> ref_ts(static_cast<size_t>(n));
        float cur = 1.0f;
        for (int32_t i = 0; i < n; ++i) {
            cur += static_cast<float>(rng() % 10u) * 0.05f;
            ref_ts[static_cast<size_t>(i)] = cur;
        }
        std::vector<float> fast_ts = ref_ts;
        const float cutoff = (trial % 5 == 0)
            ? std::numeric_limits<float>::quiet_NaN()
            : (1.0f + static_cast<float>(trial % 25) * 0.2f);

        // Vanilla 0x010b5f30..0x010b5f60 repeated RemoveAt(0)
        int32_t ref_cnt = n;
        while (ref_cnt > 0 && (cutoff > ref_ts[0])) {
            for (int32_t k = 0; k + 1 < ref_cnt; ++k) {
                ref_ts[static_cast<size_t>(k)] = ref_ts[static_cast<size_t>(k + 1)];
            }
            --ref_cnt;
        }

        const int32_t fast_cnt = s9d_compact_timestamps_pure(
            fast_ts.empty() ? nullptr : fast_ts.data(), n, cutoff);
        if (ref_cnt != fast_cnt) {
            ok = false;
            break;
        }
        if (fast_cnt > 0 &&
            std::memcmp(ref_ts.data(), fast_ts.data(), static_cast<size_t>(fast_cnt) * sizeof(float)) != 0) {
            ok = false;
            break;
        }
    }
    check(ok, "100/100 timestamp window compactions (incl. NaN & ties) match vanilla RemoveAt(0) loop");
}

// ============================================================================
// 7. Live Win64 XMM Float + 5th Stack Argument Detour Round-Trip ABI Test
// ============================================================================
using TestShipGfxFn = uint8_t (__fastcall*)(void* self, float dt_sim, float dt_real, void* scene, void* view);
TestShipGfxFn g_orig_test_ship_gfx = nullptr;

struct XmmAbiCapture {
    void*    self    = nullptr;
    uint32_t sim_u32 = 0;
    uint32_t real_u32= 0;
    void*    scene   = nullptr;
    void*    view    = nullptr;
    uint32_t calls   = 0;
};
XmmAbiCapture g_abi_cap{};

uint8_t __fastcall detour_test_ship_gfx_abi(
    void* self,
    float dt_sim,
    float dt_real,
    void* scene,
    void* view)
{
    uint32_t s_bits = 0, r_bits = 0;
    std::memcpy(&s_bits, &dt_sim,  4);
    std::memcpy(&r_bits, &dt_real, 4);
    if (s_bits == 0xFFFFFFFFu) { // special fast-skip sentinel
        return 0u;
    }
    return g_orig_test_ship_gfx(self, dt_sim, dt_real, scene, view);
}

__declspec(noinline) uint8_t __fastcall target_ship_gfx_abi_body(
    void* self,
    float dt_sim,
    float dt_real,
    void* scene,
    void* view)
{
    g_abi_cap.self = self;
    std::memcpy(&g_abi_cap.sim_u32,  &dt_sim,  4);
    std::memcpy(&g_abi_cap.real_u32, &dt_real, 4);
    g_abi_cap.scene = scene;
    g_abi_cap.view  = view;
    ++g_abi_cap.calls;
    return 1u;
}

void test_win64_xmm_float_and_stack5_detour_abi() {
    // Emit a real 32-byte x64 stub matching 0x010afe00's prologue (`48 8b c4; 48 89 58 10; ...`)
    // that tail-jumps to `target_ship_gfx_abi_body`, then detour it with `mts_install_detour`!
    void* exec_mem = mts_alloc_near_exec(
        reinterpret_cast<uintptr_t>(&target_ship_gfx_abi_body), 64u);
    check(exec_mem != nullptr, "Allocated near-exec stub for Win64 XMM float ABI test");
    if (!exec_mem) return;

    auto* code = static_cast<uint8_t*>(exec_mem);
    // +0x00: 48 8B C4          mov rax, rsp          (3B)
    // +0x03: 48 89 58 10       mov [rax + 0x10], rbx (4B) -> 7B clean stolen window!
    // +0x07: 4C 89 48 20       mov [rax + 0x20], r9  (4B)
    // +0x0B: 90                nop                   (1B) -> 12B verified signature
    // +0x0C: FF 25 00 00 00 00 jmp qword ptr [rip+0] (6B + 8B target VA)
    const uint8_t prefix[12] = {
        0x48, 0x8b, 0xc4,
        0x48, 0x89, 0x58, 0x10,
        0x4c, 0x89, 0x48, 0x20,
        0x90
    };
    std::memcpy(code, prefix, sizeof(prefix));
    code[12] = 0xFF;
    code[13] = 0x25;
    *reinterpret_cast<uint32_t*>(code + 14) = 0u;
    *reinterpret_cast<uintptr_t*>(code + 18) =
        reinterpret_cast<uintptr_t>(&target_ship_gfx_abi_body);
    FlushInstructionCache(GetCurrentProcess(), code, 32u);

    const bool installed = mts_install_detour(
        "Test_S9D2_XmmFloatStack5Abi",
        reinterpret_cast<uintptr_t>(code),
        reinterpret_cast<void*>(&detour_test_ship_gfx_abi),
        reinterpret_cast<void**>(&g_orig_test_ship_gfx),
        prefix,
        sizeof(prefix));
    check(installed && g_orig_test_ship_gfx != nullptr && code[0] == 0xE9u,
          "Installed 5-byte near E9 detour on 0x010afe00-style XMM float + stack5 stub");

    auto fn = reinterpret_cast<TestShipGfxFn>(code);
    void* const p_self  = reinterpret_cast<void*>(0x1111222233334444ULL);
    void* const p_scene = reinterpret_cast<void*>(0x5555666677778888ULL);
    void* const p_view  = reinterpret_cast<void*>(0x9999AAAABBBBCCCCULL);
    const float f_sim   = 0.016666668f;
    const float f_real  = 0.110250004f;
    uint32_t exp_sim = 0, exp_real = 0;
    std::memcpy(&exp_sim,  &f_sim,  4);
    std::memcpy(&exp_real, &f_real, 4);

    g_abi_cap = {};
    const uint8_t ret = fn(p_self, f_sim, f_real, p_scene, p_view);
    check(ret == 1u &&
          g_abi_cap.calls == 1u &&
          g_abi_cap.self == p_self &&
          g_abi_cap.sim_u32 == exp_sim &&
          g_abi_cap.real_u32 == exp_real &&
          g_abi_cap.scene == p_scene &&
          g_abi_cap.view == p_view,
          "Win64 XMM1/XMM2 32-bit float + R9 + 5th stack arg [RSP+0x28] preserved bit-for-bit");

    mts_uninstall_all_detours();
    check(std::memcmp(code, prefix, sizeof(prefix)) == 0,
          "mts_uninstall_all_detours restored original 12-byte prologue cleanly");
}

// ============================================================================
// 8. End-to-End 4-Detour Synthetic Battle Simulation (S9D1 + S9D2 + S9D3 + S9D4)
// ============================================================================
std::atomic<uint64_t> g_mock_fleet_fx_calls{ 0 };
std::atomic<uint64_t> g_mock_pose_calls{ 0 };
std::atomic<uint64_t> g_mock_work_beam_calls{ 0 };
std::atomic<uint64_t> g_mock_aura_fx_calls{ 0 };
std::atomic<uint64_t> g_mock_release_handle_calls{ 0 };
std::atomic<uint64_t> g_mock_destroy_mesh_calls{ 0 };
std::atomic<uint64_t> g_mock_rem_range_u32_calls{ 0 };

uint8_t __fastcall mock_ret_true(const void*)  { return 1u; }
uint8_t __fastcall mock_ret_false(const void*) { return 0u; }

const void* __fastcall mock_ship_get_coord_sub20(const void* sub20) {
    return static_cast<const uint8_t*>(sub20) + 0xa88u;
}

void __fastcall mock_mgr_update_fleet_fx(void*, float) {
    g_mock_fleet_fx_calls.fetch_add(1u, std::memory_order_relaxed);
}

uint8_t __fastcall mock_mgr_should_show_ship(const void*, const void*) {
    return 1u;
}

void __fastcall mock_ensure_entities(void*, void*, void*, int32_t) {}

void __fastcall mock_update_pose(void*, void*, void*, int32_t, float, void*) {
    g_mock_pose_calls.fetch_add(1u, std::memory_order_relaxed);
}

int64_t* __fastcall mock_calc_hull_ratio(int64_t* out_fp, const void* cur_p, const void* max_p) {
    const int64_t cur = *reinterpret_cast<const int64_t*>(cur_p);
    const int64_t mx  = *reinterpret_cast<const int64_t*>(max_p);
    *out_fp = (mx > 0) ? ((cur * 100000LL) / mx) : 100000LL;
    return out_fp;
}

uint8_t g_dummy_color_src[0x300]{};
uint8_t* __fastcall mock_get_ship_color_src(void*) { return g_dummy_color_src; }
void __fastcall mock_copy_color_uniforms(void* dst, const void* src) { std::memcpy(dst, src, 16u); }
void __fastcall mock_apply_shader(void*, void*, void*) {}
void __fastcall mock_update_work_beam(void*, void*, void*) {
    g_mock_work_beam_calls.fetch_add(1u, std::memory_order_relaxed);
}
void __fastcall mock_update_mia_fx(void*, void*, void*) {}
void __fastcall mock_update_dmg_fx(void*, float, void*) {}
void __fastcall mock_update_aura_fx(void*, void*, void*) {
    g_mock_aura_fx_calls.fetch_add(1u, std::memory_order_relaxed);
}
uint8_t __fastcall mock_start_death_fade(void*, float, void*, void*, uint8_t) { return 1u; }
void __fastcall mock_destroy_meshes(void*, void*) {
    g_mock_destroy_mesh_calls.fetch_add(1u, std::memory_order_relaxed);
}
void __fastcall mock_gfx_release_handle(void*, void* slot_p) {
    *reinterpret_cast<void**>(slot_p) = nullptr;
    g_mock_release_handle_calls.fetch_add(1u, std::memory_order_relaxed);
}
void __fastcall mock_gfx_stop_handle(void*, void*) {}
void __fastcall mock_u32_remove_range(void*, int32_t, int32_t) {
    g_mock_rem_range_u32_calls.fetch_add(1u, std::memory_order_relaxed);
}

uint8_t g_mock_observer_country[0x40]{};
uint8_t* __fastcall mock_get_observer_country(void*) { return g_mock_observer_country; }

const void* __fastcall mock_ship_get_sys_sub40(const void* sub40) {
    // Store pointer to owning system object at ship + 0x60 (= sub40 + 0x20) in mock
    return *reinterpret_cast<const void* const*>(static_cast<const uint8_t*>(sub40) + 0x20u);
}

const void* __fastcall mock_ship_get_design_sub518(const void* sub518) {
    return *reinterpret_cast<const void* const*>(static_cast<const uint8_t*>(sub518) + 0x08u);
}

void write_abs_jmp_thunk(uint8_t* dst, void* target_fn) {
    dst[0] = 0xFF;
    dst[1] = 0x25;
    *reinterpret_cast<uint32_t*>(dst + 2) = 0u;
    *reinterpret_cast<uintptr_t*>(dst + 6) = reinterpret_cast<uintptr_t>(target_fn);
}

void commit_page_rwx(uint8_t* base, uint32_t rva, size_t span = 64u) {
    const uintptr_t p0 = reinterpret_cast<uintptr_t>(base + rva) & ~static_cast<uintptr_t>(0xFFFu);
    const uintptr_t p1 = (reinterpret_cast<uintptr_t>(base + rva + span) + 0xFFFu) & ~static_cast<uintptr_t>(0xFFFu);
    VirtualAlloc(reinterpret_cast<void*>(p0), p1 - p0, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
}

void test_live_4_detour_battle_simulation() {
    constexpr size_t kImageSpan = 0x03500000u;
    auto* img = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kImageSpan, MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(img != nullptr, "Reserved synthetic v4.6.2 image for 4-detour simulation");
    if (!img) return;

    // 1. Commit & populate exact 12-byte Stellaris v4.6.2 prologues at all 4 hooked RVAs
    const S9DSys3dRenderVerifyEntry* entries = nullptr;
    const size_t n_ent = get_s9d_sys3d_render_verify_table(&entries);
    for (size_t i = 0; i < n_ent; ++i) {
        commit_page_rwx(img, entries[i].rva, 64u);
        std::memcpy(img + entries[i].rva, entries[i].expected_bytes, entries[i].len);
        img[entries[i].rva + 12] = 0xC3;
    }

    // 2. Bind internal engine helper thunks inside synthetic image
    struct HelperBinding { uint32_t rva; void* fn; };
    const HelperBinding helpers[] = {
        { s9d_rva::kFnRetTrue,                  reinterpret_cast<void*>(&mock_ret_true) },
        { s9d_rva::kFnRetFalse,                 reinterpret_cast<void*>(&mock_ret_false) },
        { s9d_rva::kFnShipGetCoordVt1,          reinterpret_cast<void*>(&mock_ship_get_coord_sub20) },
        { s9d_rva::kTrailEffectAssign,          reinterpret_cast<void*>(&mock_trail_assign_0x0151bd80) },
        { s9d_rva::kTrailEffectUpdate,          reinterpret_cast<void*>(&mock_trail_update_0x0151bee0) },
        { s9d_rva::kMgrUpdateFleetEffects,      reinterpret_cast<void*>(&mock_mgr_update_fleet_fx) },
        { s9d_rva::kMgrShouldShowShipInSys,     reinterpret_cast<void*>(&mock_mgr_should_show_ship) },
        { s9d_rva::kShieldHitUpdateFx,          reinterpret_cast<void*>(&mock_shield_hit_update_0x0152ac10) },
        { s9d_rva::kShieldHitReleaseFx,         reinterpret_cast<void*>(&mock_shield_hit_release_0x0152a9d0) },
        { s9d_rva::kShieldHitMoveAssign,        reinterpret_cast<void*>(&mock_shield_hit_move_0x010b8010) },
        { s9d_rva::kShieldHitRemoveRange,       reinterpret_cast<void*>(&mock_shield_hit_remove_range_0x010baab0) },
        { s9d_rva::kShipGraphicsEnsureEntities, reinterpret_cast<void*>(&mock_ensure_entities) },
        { s9d_rva::kShipGraphicsUpdatePose,     reinterpret_cast<void*>(&mock_update_pose) },
        { s9d_rva::kCalcHullRatioFixed,         reinterpret_cast<void*>(&mock_calc_hull_ratio) },
        { s9d_rva::kGetShipColorSource,         reinterpret_cast<void*>(&mock_get_ship_color_src) },
        { s9d_rva::kCopyShipColorUniforms,      reinterpret_cast<void*>(&mock_copy_color_uniforms) },
        { s9d_rva::kShipGraphicsApplyShader,    reinterpret_cast<void*>(&mock_apply_shader) },
        { s9d_rva::kShipGraphicsUpdateJumpFx,   reinterpret_cast<void*>(&mock_update_work_beam) },
        { s9d_rva::kShipGraphicsUpdateMiaFx,    reinterpret_cast<void*>(&mock_update_mia_fx) },
        { s9d_rva::kShipGraphicsUpdateDmgFx,    reinterpret_cast<void*>(&mock_update_dmg_fx) },
        { s9d_rva::kShipGraphicsUpdateAuraFx,   reinterpret_cast<void*>(&mock_update_aura_fx) },
        { s9d_rva::kShipGraphicsStartDeathFade, reinterpret_cast<void*>(&mock_start_death_fade) },
        { s9d_rva::kShipGraphicsDestroyMeshes,  reinterpret_cast<void*>(&mock_destroy_meshes) },
        { s9d_rva::kGfxReleaseEffectHandle,     reinterpret_cast<void*>(&mock_gfx_release_handle) },
        { s9d_rva::kGfxStopEffectHandle,        reinterpret_cast<void*>(&mock_gfx_stop_handle) },
        { s9d_rva::kCArrayU32RemoveRange,       reinterpret_cast<void*>(&mock_u32_remove_range) },
        { s9d_rva::kGetObserverOrLocalCountry,  reinterpret_cast<void*>(&mock_get_observer_country) },
    };
    for (const auto& hb : helpers) {
        commit_page_rwx(img, hb.rva, 32u);
        write_abs_jmp_thunk(img + hb.rva, hb.fn);
    }

    // 3. Commit & populate global pointers and .rdata float constants
    const uint32_t data_rvas[] = {
        s9d_rva::kVtableShipGraphics,
        s9d_rva::kTrailFadeStepFloat,
        s9d_rva::kFixedDivisorFloat,
        s9d_rva::kInMidTickRenderFlag,
        s9d_rva::kInMidTickRenderFlag2,
        s9d_rva::kSdlVideoDevicePtr,
        s9d_rva::kFleetPoolPtr,
        s9d_rva::kNullCountryPtr,
        s9d_rva::kNullFleetPtr,
        s9d_rva::kNullShipPtr,
        s9d_rva::kNullGalObjPtr,
        s9d_rva::kGameStatePtr,
        s9d_rva::kShipPoolPtr,
        s9d_rva::kGalObjPoolPtr,
        s9d_rva::kMgrSpawnGuardByte,
        s9d_rva::kAppRootForDestroyPtr,
        s9d_rva::kInGameIdlerPtr,
        s9d_rva::kMgrTimestampWindowFloat,
        s9d_rva::kDebugSpawnDmgFxByte,
        s9d_rva::kDebugRaycastDrawByte,
        s9d_rva::kDebugDissolveOverrideByte,
        s9d_rva::kGraphicsPtr,
    };
    for (uint32_t r : data_rvas) {
        commit_page_rwx(img, r, 64u);
    }
    *reinterpret_cast<float*>(img + s9d_rva::kTrailFadeStepFloat)      = kTestFadeThresh;
    *reinterpret_cast<float*>(img + s9d_rva::kFixedDivisorFloat)       = 100000.0f;
    *reinterpret_cast<float*>(img + s9d_rva::kMgrTimestampWindowFloat) = 2.0f;
    FlushInstructionCache(GetCurrentProcess(), img, kImageSpan);

    // 4. Install all 4 real Stage 9D detours via init_s9d_sys3d_render!
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", L"1");

    MtContext ctx{};
    ctx.exe_base           = reinterpret_cast<uintptr_t>(img);
    ctx.physical_cores     = 8u;
    ctx.logical_processors = 16u;
    OptModuleResult init_res = init_s9d_sys3d_render(ctx);
    check(init_res.enabled && init_res.installed &&
          init_res.hooks_ok == 4u && init_res.hooks_failed == 0u,
          "init_s9d_sys3d_render installed all 4/4 binary detours cleanly");

    // 5. Build mock galaxy (200 total ships across galaxy, 16 active ships in viewed_sys=125)
    void* vt_true_16[32]{};
    void* vt_false_16[32]{};
    for (int i = 0; i < 32; ++i) {
        vt_true_16[i]  = img + s9d_rva::kFnRetTrue;
        vt_false_16[i] = img + s9d_rva::kFnRetFalse;
    }
    void* vt_ship_sub20[32]{};
    vt_ship_sub20[0x08 / 8] = img + s9d_rva::kFnShipGetCoordVt1;
    vt_ship_sub20[0x70 / 8] = reinterpret_cast<void*>(&mock_ret_true);

    void* vt_ship_sub40[32]{};
    vt_ship_sub40[0x80 / 8] = reinterpret_cast<void*>(&mock_ship_get_sys_sub40);

    void* vt_ship_sub518[8]{};
    vt_ship_sub518[0x10 / 8] = reinterpret_cast<void*>(&mock_ship_get_design_sub518);

    // Observer country: (obs + 0x18)->vt[1]() == false -> observer mode!
    *reinterpret_cast<void***>(g_mock_observer_country + 0x18u) = vt_false_16;

    // Viewed solar system CGalacticObject (handle = 125) + other system (handle = 77)
    std::vector<uint8_t> sys_125(0x80, 0u), sys_77(0x80, 0u), null_gal(0x80, 0u);
    *reinterpret_cast<void***>(sys_125.data())  = vt_true_16;
    *reinterpret_cast<uint32_t*>(sys_125.data() + 0x08u) = 125u;
    *reinterpret_cast<void***>(sys_77.data())   = vt_true_16;
    *reinterpret_cast<uint32_t*>(sys_77.data() + 0x08u)  = 77u;
    *reinterpret_cast<void***>(null_gal.data()) = vt_false_16;

    std::vector<uint8_t> gal_slots(256u * 16u, 0u);
    *reinterpret_cast<uint8_t**>(gal_slots.data() + 125u * 16u + 8u) = sys_125.data();
    *reinterpret_cast<uint8_t**>(gal_slots.data() + 77u  * 16u + 8u) = sys_77.data();
    std::vector<uint8_t> gal_pool(0x30, 0u);
    *reinterpret_cast<uint8_t**>(gal_pool.data() + s9d_rva::kPoolSlotsOff) = gal_slots.data();
    *reinterpret_cast<uint32_t*>(gal_pool.data() + s9d_rva::kPoolCapOff)   = 256u;

    // 2 Fleets: Fleet 1 (combat order 0x1111 -> work-beam skipped!), Fleet 2 (survey order 0x2ee2 -> work-beam called!)
    std::vector<uint8_t> ord_combat(0x40, 0u), ord_survey(0x40, 0u), ord_null(0x40, 0u);
    void* vt_ord_inactive[40]{};
    void* vt_ord_active[40]{};
    for (int i = 0; i < 40; ++i) {
        vt_ord_inactive[i] = reinterpret_cast<void*>(&mock_ret_false);
        vt_ord_active[i]   = reinterpret_cast<void*>(&mock_ret_false);
    }
    vt_ord_active[0x38 / 8] = reinterpret_cast<void*>(&mock_ret_true);

    *reinterpret_cast<void***>(ord_null.data())          = vt_ord_inactive;
    *reinterpret_cast<void***>(ord_combat.data())        = vt_ord_active;
    *reinterpret_cast<uint8_t**>(ord_combat.data() + 8u) = ord_null.data();
    *reinterpret_cast<uint32_t*>(ord_combat.data() + 0x18u) = 0x1111u;

    *reinterpret_cast<void***>(ord_survey.data())        = vt_ord_active;
    *reinterpret_cast<uint8_t**>(ord_survey.data() + 8u) = ord_null.data();
    *reinterpret_cast<uint32_t*>(ord_survey.data() + 0x18u) = 0x2ee2u; // civilian survey work beam!

    std::vector<uint8_t> fleet_1(0x1300, 0u), fleet_2(0x1300, 0u), null_fleet(0x1300, 0u);
    const uint32_t fh1 = (1u << 24) | 1u;
    const uint32_t fh2 = (1u << 24) | 2u;
    *reinterpret_cast<void***>(fleet_1.data() + 0x18u)    = vt_true_16;
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x30u)  = fh1;
    *reinterpret_cast<uint8_t**>(fleet_1.data() + 0x2c8u) = ord_combat.data();
    *reinterpret_cast<uint32_t*>(fleet_1.data() + 0x690u) = 5u; // > 1 -> no MIA fx

    *reinterpret_cast<void***>(fleet_2.data() + 0x18u)    = vt_true_16;
    *reinterpret_cast<uint32_t*>(fleet_2.data() + 0x30u)  = fh2;
    *reinterpret_cast<uint8_t**>(fleet_2.data() + 0x2c8u) = ord_survey.data();
    *reinterpret_cast<uint32_t*>(fleet_2.data() + 0x690u) = 5u;

    *reinterpret_cast<void***>(null_fleet.data() + 0x18u) = vt_false_16;

    std::vector<uint8_t> fleet_slots(16u * 16u, 0u);
    *reinterpret_cast<uint8_t**>(fleet_slots.data() + 1u * 16u + 8u) = fleet_1.data();
    *reinterpret_cast<uint8_t**>(fleet_slots.data() + 2u * 16u + 8u) = fleet_2.data();
    std::vector<uint8_t> fleet_pool(0x30, 0u);
    *reinterpret_cast<uint8_t**>(fleet_pool.data() + s9d_rva::kPoolSlotsOff) = fleet_slots.data();
    *reinterpret_cast<uint32_t*>(fleet_pool.data() + s9d_rva::kPoolCapOff)   = 16u;

    // Ship design & ship_size
    std::vector<uint8_t> ship_size_obj(0x140, 0u), design_sec0(0x20, 0u), design_obj(0x40, 0u);
    *reinterpret_cast<void***>(ship_size_obj.data())        = vt_true_16;
    ship_size_obj[0x100u]                                   = 0u; // trails enabled
    *reinterpret_cast<uint8_t**>(design_sec0.data() + 8u)   = ship_size_obj.data();
    *reinterpret_cast<uint8_t**>(design_obj.data() + 0x20u) = design_sec0.data();

    // 200 ships: 0..15 in sys 125 (already registered 0..15), 16..199 in sys 77 (unregistered -1)
    constexpr int32_t kTotalShips  = 200;
    constexpr int32_t kActiveShips = 16;
    std::vector<std::vector<uint8_t>> ships(kTotalShips, std::vector<uint8_t>(0x1340, 0u));
    std::vector<uint8_t> null_ship(0x1340, 0u);
    *reinterpret_cast<void***>(null_ship.data()) = vt_false_16;

    std::vector<uint8_t> ship_slots(256u * 16u, 0u);
    std::vector<uint32_t> all_ship_handles(kTotalShips);
    for (int32_t i = 0; i < kTotalShips; ++i) {
        const uint32_t sh = (2u << 24) | static_cast<uint32_t>(i);
        all_ship_handles[static_cast<size_t>(i)] = sh;
        uint8_t* s = ships[static_cast<size_t>(i)].data();
        *reinterpret_cast<void***>(s)               = vt_true_16;
        *reinterpret_cast<uint32_t*>(s + 0x18u)     = sh;
        *reinterpret_cast<void***>(s + 0x20u)       = vt_ship_sub20;
        *reinterpret_cast<void***>(s + 0x40u)       = vt_ship_sub40;
        const bool in_125 = (i < kActiveShips);
        *reinterpret_cast<uint8_t**>(s + 0x60u)     = in_125 ? sys_125.data() : sys_77.data();
        *reinterpret_cast<uint32_t*>(s + 0x510u)    = (1u << 11u); // visible bit 11 set, bit 8 clear
        *reinterpret_cast<void***>(s + 0x518u)      = vt_ship_sub518;
        *reinterpret_cast<uint8_t**>(s + 0x520u)    = design_obj.data();
        *reinterpret_cast<uint32_t*>(s + 0xa58u)    = (i == 15) ? fh2 : fh1; // ship 15 is survey ship!
        *reinterpret_cast<uint32_t*>(s + 0xac8u)    = in_125 ? 125u : 77u;   // coord->sys_handle
        *reinterpret_cast<int64_t*>(s + 0xb00u)     = 80000LL;               // cur hull
        *reinterpret_cast<int64_t*>(s + 0xfb8u)     = 100000LL;              // max hull
        *reinterpret_cast<int32_t*>(s + 0xde4u)     = (i == 14) ? 1 : 0;     // ship 14 has aura!
        *reinterpret_cast<int32_t*>(s + 0x100cu)    = in_125 ? i : -1;
        *reinterpret_cast<uint8_t**>(ship_slots.data() + static_cast<size_t>(i) * 16u + 8u) = s;
    }

    std::vector<uint8_t> ship_pool(0x30, 0u);
    *reinterpret_cast<uint8_t**>(ship_pool.data() + s9d_rva::kPoolSlotsOff) = ship_slots.data();
    *reinterpret_cast<uint32_t*>(ship_pool.data() + s9d_rva::kPoolCapOff)   = 256u;

    // Active CShipGraphics[16] + CTrailEffect[16] + DyingTrails[8] + Timestamps[6]
    std::vector<uint8_t> dummy_pdx_entity(0x180, 0u);
    dummy_pdx_entity[0x158u] = 1u;
    std::vector<uint8_t> entity_slots(kActiveShips * s9d_rva::kShipEntitySlotStride, 0u);
    std::vector<uint8_t> active_ship_gfx(kActiveShips * s9d_rva::kShipGraphicsStride, 0u);
    std::vector<uint8_t> active_trails(kActiveShips * s9d_rva::kTrailEffectStride, 0u);
    std::vector<uint8_t> dying_trails(8u * s9d_rva::kTrailEffectStride, 0u);
    std::vector<float>   timestamps = { 0.1f, 0.2f, 0.5f, 4.5f, 4.8f, 4.9f };

    for (int32_t i = 0; i < kActiveShips; ++i) {
        uint8_t* slot = entity_slots.data() + static_cast<size_t>(i) * s9d_rva::kShipEntitySlotStride;
        *reinterpret_cast<uint8_t**>(slot + 8u) = dummy_pdx_entity.data();

        uint8_t* sg = active_ship_gfx.data() + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;
        *reinterpret_cast<uintptr_t*>(sg)        = reinterpret_cast<uintptr_t>(img + s9d_rva::kVtableShipGraphics);
        *reinterpret_cast<uint32_t*>(sg + 0x1cu) = all_ship_handles[static_cast<size_t>(i)];
        *reinterpret_cast<int32_t*>(sg + 0x38u)  = 0;
        *reinterpret_cast<uint8_t**>(sg + 0x48u) = slot;
        *reinterpret_cast<int32_t*>(sg + 0x54u)  = 1;
        *reinterpret_cast<uint32_t*>(sg + 0x2d8u)= 0xFFFFFFFFu;

        uint8_t* tr = active_trails.data() + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
        *reinterpret_cast<float*>(tr + 0xe0cu)   = 0.005f;
    }

    // 4 of 8 dying trails expire on this frame, 4 survive via inline timer
    for (int32_t i = 0; i < 8; ++i) {
        uint8_t* dt = dying_trails.data() + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
        const bool exp = (i >= 4); // tail 4 expire simultaneously -> 0 3.6KB copies needed!
        *reinterpret_cast<float*>(dt + 0xe0cu)    = exp ? 0.050f : 0.002f;
        *reinterpret_cast<uint32_t*>(dt + 0xe14u) = 2u;
        *reinterpret_cast<float*>(dt + 0xc00u)    = exp ? 0.001f : 0.9f;
        *reinterpret_cast<float*>(dt + 0xc04u)    = exp ? 0.001f : 0.9f;
    }

    std::vector<uint8_t> mgr(0x100, 0u);
    *reinterpret_cast<uint8_t**>(mgr.data() + 0x08u) = active_ship_gfx.data();
    *reinterpret_cast<int32_t*>(mgr.data() + 0x10u)  = kActiveShips;
    *reinterpret_cast<int32_t*>(mgr.data() + 0x14u)  = kActiveShips;
    *reinterpret_cast<uint8_t**>(mgr.data() + 0x20u) = active_trails.data();
    *reinterpret_cast<int32_t*>(mgr.data() + 0x28u)  = kActiveShips;
    *reinterpret_cast<int32_t*>(mgr.data() + 0x2cu)  = kActiveShips;
    *reinterpret_cast<uint8_t**>(mgr.data() + 0x38u) = dying_trails.data();
    *reinterpret_cast<int32_t*>(mgr.data() + 0x40u)  = 8;
    *reinterpret_cast<int32_t*>(mgr.data() + 0x44u)  = 8;
    *reinterpret_cast<float*>(mgr.data() + 0x80u)    = 5.0f; // cur_time = 5.016 -> cutoff = 3.016 (drops 3!)
    *reinterpret_cast<float**>(mgr.data() + 0x90u)   = timestamps.data();
    *reinterpret_cast<int32_t*>(mgr.data() + 0x98u)  = 6;
    *reinterpret_cast<int32_t*>(mgr.data() + 0x9cu)  = 6;

    std::vector<uint8_t> fake_gs(0x400, 0u);
    *reinterpret_cast<uint32_t*>(fake_gs.data() + s9d_rva::kGameStateSubTickOff)       = 777u;
    *reinterpret_cast<uint32_t**>(fake_gs.data() + s9d_rva::kGameStateAllShipsDataOff) = all_ship_handles.data();
    *reinterpret_cast<int32_t*>(fake_gs.data() + s9d_rva::kGameStateAllShipsSizeOff)   = kTotalShips;

    std::vector<uint8_t> fake_idler(0xc00, 0u);
    *reinterpret_cast<int32_t*>(fake_idler.data() + s9d_rva::kIdlerViewedSysOff) = 125;

    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGameStatePtr)   = fake_gs.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kInGameIdlerPtr) = fake_idler.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kGalObjPoolPtr)  = gal_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullGalObjPtr)  = null_gal.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kShipPoolPtr)    = ship_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullShipPtr)    = null_ship.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kFleetPoolPtr)   = fleet_pool.data();
    *reinterpret_cast<uint8_t**>(img + s9d_rva::kNullFleetPtr)   = null_fleet.data();

    void* view_ctx_obj = nullptr;
    void** view_ctx_vt_holder = vt_true_16;
    view_ctx_obj = &view_ctx_vt_holder;

    g_mock_fleet_fx_calls.store(0);
    g_mock_pose_calls.store(0);
    g_mock_work_beam_calls.store(0);
    g_mock_aura_fx_calls.store(0);
    g_mock_release_handle_calls.store(0);
    g_mock_destroy_mesh_calls.store(0);
    g_mock_rem_range_u32_calls.store(0);

    // 6. Invoke S9D1 + S9D2 + S9D3 directly through the detoured entry point at 0x010b5e80!
    auto fn_mgr_entry = reinterpret_cast<void(__fastcall*)(void*, float, float, void*)>(
        img + s9d_rva::kShipGraphicsMgrUpdate);
    fn_mgr_entry(mgr.data(), 0.016f, 0.016f, view_ctx_obj);

    check(*reinterpret_cast<int32_t*>(mgr.data() + 0x44u) == 4,
          "Live S9D1 detour compacted 8 dying trails -> 4 survivors");
    check(*reinterpret_cast<int32_t*>(mgr.data() + 0x9cu) == 3,
          "Live S9D1 detour compacted 6 timestamps -> 3 survivors");
    check(g_mock_pose_calls.load() == static_cast<uint64_t>(kActiveShips),
          "Live S9D2+S9D3 fast path updated 3D pose on all 16 active ships in viewed_sys=125");
    check(g_mock_work_beam_calls.load() == 1u,
          "Work-beam updater ran ONLY on the 1 survey ship (skipped 15 combat ships in O(1))");
    check(g_mock_aura_fx_calls.load() == 1u,
          "Ship-aura updater ran ONLY on the 1 aura-equipped ship (skipped 15 non-aura ships in O(1))");

    // 7. Also invoke S9D3 (0x010ae7f0) and S9D4 (0x010ae420) standalone detoured entry points!
    auto fn_tf_entry = reinterpret_cast<void(__fastcall*)(void*, float, void*)>(
        img + s9d_rva::kShipGraphicsTransform);
    fn_tf_entry(active_ship_gfx.data(), 0.016f, mgr.data() + 0x60u);
    check(g_mock_pose_calls.load() == static_cast<uint64_t>(kActiveShips + 1),
          "Standalone S9D3 0x010ae7f0 detour executed fast transform cleanly");

    // Give ship 0 one non-null aux handle (+0x128) and three null aux handles (+0x148, +0x130, +0x138)
    *reinterpret_cast<void**>(active_ship_gfx.data() + 0x128u) = reinterpret_cast<void*>(0xCAFEULL);
    auto fn_destroy_entry = reinterpret_cast<void(__fastcall*)(void*, void*)>(
        img + s9d_rva::kShipGraphicsDestroy);
    fn_destroy_entry(active_ship_gfx.data(), mgr.data() + 0x60u);

    const S9DSys3dRenderStats st = get_s9d_sys3d_render_stats();
    check(g_mock_destroy_mesh_calls.load() == 1u &&
          g_mock_release_handle_calls.load() == 1u &&
          st.destroy_null_releases_elided == 3u,
          "Live S9D4 0x010ae420 detour released non-null +0x128 and elided 3/4 null std::function releases");
    check(st.galaxy_ships_prefiltered == static_cast<uint64_t>(kTotalShips) &&
          st.dying_trails_copies_saved == 4u &&
          st.sub_fx_noop_skips >= 60u,
          "Telemetry recorded 200 prefiltered galaxy ships, 4 saved 3.6KB copies, and 60+ elided sub-fx calls");

    shutdown_s9d_sys3d_render(false);
    mts_uninstall_all_detours();
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SYS3D_RENDER", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SUBTICK_DEDUP", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_MGR_UPDATE", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S9D_SHIP_GFX", nullptr);

    VirtualFree(img, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::printf("================================================================\n");
    std::printf("  Stage 9D Unit & PE64 Verification Suite (opt_s9d_sys3d_render)\n");
    std::printf("================================================================\n");

    test_live_pe64_signatures();
    test_subtick_dedup_state_machine();
    test_live_midtick_api_and_lifecycle();
    test_dying_trail_compaction_equivalence();
    test_shield_hit_compaction_equivalence();
    test_timestamp_window_compaction();
    test_win64_xmm_float_and_stack5_detour_abi();
    test_live_4_detour_battle_simulation();

    const int passed = g_pass.load();
    const int failed = g_fail.load();
    std::printf("================================================================\n");
    std::printf("  Result: %d passed, %d failed\n", passed, failed);
    std::printf("================================================================\n");
    return (failed == 0) ? 0 : 1;
}
