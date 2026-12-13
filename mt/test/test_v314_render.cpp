// Standalone verification, PE64/x64-decoder static audit, IAT audit, and full
// algorithmic parity test suite for mts::v314::opt_v314_render (Circinus v3.14).

#include "hook.h"
#include "mt_module.h"
#include "v314/opt_v314_render.h"

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <set>
#include <string>
#include <vector>
#include <windows.h>

namespace mts::v314 {
void s6_resolve_smooth_config(int32_t* out_budget_ms, int32_t* out_hold_ms) noexcept;

bool s6_eval_smooth_cam_trigger(
    int64_t      now_qpc,
    int64_t      sample_period_qpc,
    int32_t      viewed_system_id,
    const float* cam_vp,
    const float* cam_pos,
    bool         focused_or_inside,
    bool         cam_locked,
    bool         cam_input_active,
    bool*        io_initialized,
    int32_t*     io_last_viewed_sys,
    float*       io_last_vp,
    float*       io_last_pos,
    int64_t*     io_last_sample_qpc,
    bool*        out_is_sys_switch,
    bool*        out_perceptible_cam_moved,
    bool*        out_lock_suppressed) noexcept;

bool s6_smooth_budget_should_defer(
    int64_t   now_qpc,
    int64_t   smooth_until_qpc,
    int64_t   frame_period_qpc,
    int64_t   sim_budget_qpc,
    bool      is_single_player,
    bool      window_active,
    uint8_t   game_paused,
    int32_t   game_speed,
    uint8_t   in_midtick,
    bool      upcoming_is_day_tick,
    bool*     io_window_active,
    int64_t*  io_window_start_qpc,
    int64_t*  io_sim_used_qpc,
    uint32_t* io_ticks_in_window,
    uint32_t  rendered_since_tick,
    int64_t   est_subtick_qpc,
    int64_t   last_day_tick_qpc) noexcept;

void s6_smooth_budget_record_tick(
    int64_t   tick_start_qpc,
    int64_t   tick_dur_qpc,
    bool      was_day_tick,
    bool*     io_window_active,
    int64_t*  io_window_start_qpc,
    int64_t*  io_sim_used_qpc,
    uint32_t* io_ticks_in_window,
    int64_t*  io_est_subtick_qpc,
    int64_t*  io_last_day_tick_qpc) noexcept;
} // namespace mts::v314

namespace {

int g_checks = 0;
int g_fails  = 0;

void CHECK(bool cond, const char* fmt, ...) {
    ++g_checks;
    if (!cond) {
        ++g_fails;
        std::printf("[FAIL] ");
        va_list ap;
        va_start(ap, fmt);
        std::vprintf(fmt, ap);
        va_end(ap);
        std::printf("\n");
    }
}

uint32_t xorshift32(uint32_t& s) {
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    return s;
}

constexpr const char* kStellarisV314DirExe = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_3.14\\stellaris.exe";
constexpr const char* kStellarisDefaultExe = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";

// ============================================================================
// PE64 + .pdata + IAT Reader (read-only on D:\...\stellaris.exe)
// ============================================================================

struct PeV314Image {
    bool valid = false;
    uint64_t image_base = 0;
    uint32_t time_date_stamp = 0;
    uint32_t size_of_image = 0;
    IMAGE_DATA_DIRECTORY exc_dir{};
    IMAGE_DATA_DIRECTORY imp_dir{};
    std::vector<IMAGE_SECTION_HEADER> sections;
    std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY> pdata;
    std::ifstream file;

    uint32_t rva_to_file_off(uint32_t rva, size_t len) const {
        for (const auto& s : sections) {
            const uint32_t va = s.VirtualAddress;
            const uint32_t span = (s.Misc.VirtualSize > s.SizeOfRawData) ? s.Misc.VirtualSize : s.SizeOfRawData;
            if (rva >= va && static_cast<uint64_t>(rva) + len <= static_cast<uint64_t>(va) + span) {
                return s.PointerToRawData + (rva - va);
            }
        }
        return 0;
    }

    bool read_rva(uint32_t rva, void* out, size_t len) {
        if (!valid) return false;
        const uint32_t off = rva_to_file_off(rva, len);
        if (off == 0 && rva != 0) return false;
        file.clear();
        file.seekg(off, std::ios::beg);
        file.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len));
        return static_cast<bool>(file);
    }

    uint64_t read_u64(uint32_t rva) {
        uint64_t v = 0;
        read_rva(rva, &v, sizeof(v));
        return v;
    }

    std::string read_cstr(uint32_t rva, size_t max_len = 128) {
        std::string out;
        char ch = 0;
        for (size_t i = 0; i < max_len; ++i) {
            if (!read_rva(rva + static_cast<uint32_t>(i), &ch, 1) || ch == '\0') break;
            out.push_back(ch);
        }
        return out;
    }

    bool has_enclosing_pdata(uint32_t rva, bool* out_exact_start) const {
        for (const auto& rf : pdata) {
            if (rf.BeginAddress <= rva && rva < rf.EndAddress) {
                if (out_exact_start) *out_exact_start = (rf.BeginAddress == rva);
                return true;
            }
        }
        if (out_exact_start) *out_exact_start = false;
        return false;
    }
};

bool open_pe_v314_at(PeV314Image& pe, const char* path) {
    if (!path || !path[0]) return false;
    pe.valid = false;
    pe.sections.clear();
    pe.pdata.clear();
    if (pe.file.is_open()) pe.file.close();
    pe.file.clear();
    pe.file.open(path, std::ios::binary);
    if (!pe.file) return false;

    IMAGE_DOS_HEADER dos{};
    pe.file.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!pe.file || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) return false;

    pe.file.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    pe.file.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (!pe.file || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.FileHeader.TimeDateStamp != 0x67e6baf7u) {
        pe.file.close();
        return false;
    }

    pe.image_base      = nt.OptionalHeader.ImageBase;
    pe.time_date_stamp = nt.FileHeader.TimeDateStamp;
    pe.size_of_image   = nt.OptionalHeader.SizeOfImage;
    pe.exc_dir         = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    pe.imp_dir         = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    pe.sections.resize(nt.FileHeader.NumberOfSections);
    pe.file.read(reinterpret_cast<char*>(pe.sections.data()),
                 static_cast<std::streamsize>(pe.sections.size() * sizeof(IMAGE_SECTION_HEADER)));
    if (!pe.file) {
        pe.file.close();
        return false;
    }
    pe.valid = true;

    if (pe.exc_dir.VirtualAddress && pe.exc_dir.Size >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
        const size_t cnt = pe.exc_dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        pe.pdata.resize(cnt);
        if (!pe.read_rva(pe.exc_dir.VirtualAddress, pe.pdata.data(), cnt * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY))) {
            pe.pdata.clear();
        }
    }
    return true;
}

bool open_pe_v314(PeV314Image& pe) {
    char env_buf[1024]{};
    const DWORD env_len = GetEnvironmentVariableA("STELLARIS_V314_EXE", env_buf, sizeof(env_buf));
    if (env_len > 0 && env_len < sizeof(env_buf)) {
        if (_stricmp(env_buf, "NONE") == 0 || _stricmp(env_buf, "0") == 0 || _stricmp(env_buf, "SKIP") == 0) {
            return false;
        }
        return open_pe_v314_at(pe, env_buf);
    }
    if (open_pe_v314_at(pe, kStellarisV314DirExe)) return true;
    return open_pe_v314_at(pe, kStellarisDefaultExe);
}

// ============================================================================
// Test 0: Static PE64, Signatures, Stolen Bytes, .pdata, IAT, VTable Audit
// ============================================================================

void test_pe_static_verification() {
    const mts::v314::RenderHookVerifyEntry* table = nullptr;
    const size_t n = mts::v314::get_render_verify_table(&table);
    CHECK(table != nullptr && n == 15u, "Verify table exposes all 15 detour/patch entries");

    std::set<uint32_t> seen_rvas;
    // Reserved RVAs owned by sibling v314 modules (must NEVER collide!)
    const uint32_t kSiblingRvas[] = {
        0x00161940u, // ShouldRenderMidTick (@v314-sched)
        0x00161a20u, // MidTickRender (@v314-sched)
        0x0177cc60u, // Sin_QuarterTurn (@v314-alloc-math)
        0x0177cd90u, // Sin (@v314-alloc-math)
        0x0177ce40u, // Cos (@v314-alloc-math)
        0x00166f20u, // UpdateShipParallel (@v314-alloc-math)
    };

    for (size_t i = 0; i < n; ++i) {
        const auto& e = table[i];
        CHECK(seen_rvas.insert(e.rva).second, "Unique RVA for %s (0x%08x)", e.name, e.rva);
        for (uint32_t sib : kSiblingRvas) {
            CHECK(e.rva != sib, "Zero cross-module RVA collision for %s @ 0x%08x", e.name, e.rva);
        }
    }

    PeV314Image pe;
    if (!open_pe_v314(pe)) {
        std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    CHECK(pe.image_base == 0x140000000ULL, "PE ImageBase == 0x140000000");
    CHECK(pe.time_date_stamp == 0x67e6baf7u, "PE TimeDateStamp == 0x67e6baf7 (v3.14 b9c5)");
    CHECK(pe.size_of_image == 0x03011000u, "PE SizeOfImage == 0x03011000");

    for (size_t i = 0; i < n; ++i) {
        const auto& e = table[i];

        uint8_t actual[32] = {};
        CHECK(pe.read_rva(e.rva, actual, sizeof(actual)), "Read 32B @ 0x%08x (%s)", e.rva, e.name);
        CHECK(std::memcmp(actual, e.expected_bytes, e.len) == 0,
              "Exact %zuB signature match for %s @ 0x%08x", e.len, e.name, e.rva);

        // Verify stolen-byte safety via mts::decode_x64_insn (>=5B, zero short branches, zero rets)
        size_t stolen = 0;
        bool shbr = false;
        bool ret_in = false;
        bool decode_ok = true;
        const size_t need = e.is_code_patch ? 14u : 5u;
        while (stolen < need) {
            const mts::DecodedInsn ins = mts::decode_x64_insn(actual + stolen, sizeof(actual) - stolen);
            if (!ins.valid || ins.len == 0) {
                decode_ok = false;
                break;
            }
            if (ins.is_short_br) shbr = true;
            if (ins.is_ret)      ret_in = true;
            stolen += ins.len;
        }
        CHECK(decode_ok && stolen >= need && !shbr && !ret_in,
              "x64 prologue safety for %s @ 0x%08x (stolen=%zuB, shbr=%d, ret=%d)",
              e.name, e.rva, stolen, shbr ? 1 : 0, ret_in ? 1 : 0);

        // Verify .pdata invariants:
        // - Standard detours except compact leaf functions Unlink (0x01822460) & InsertAfter (0x01822580)
        //   must have an exact .pdata function start.
        // - Mid-function patch GuiHandleInputLoop (0x0181a310) must be enclosed inside GuiHandleInput (0x01819c20).
        bool exact_start = false;
        const bool enclosed = pe.has_enclosing_pdata(e.rva, &exact_start);
        if (e.is_code_patch) {
            CHECK(enclosed && !exact_start, "Mid-fn patch %s enclosed inside HandleInput .pdata", e.name);
        } else if (e.rva != mts::v314::render_rva::kGuiObjUnlink &&
                   e.rva != mts::v314::render_rva::kGuiObjInsertAfter) {
            CHECK(enclosed && exact_start, "Exact .pdata entry for detour %s @ 0x%08x", e.name, e.rva);
        }
    }

    // Verify S6R3b resume instruction (0x0181a37d = test r13, r13 -> 4d 85 ed)
    {
        uint8_t resume_bytes[3] = {};
        CHECK(pe.read_rva(mts::v314::render_rva::kGuiHandleInputResume, resume_bytes, 3) &&
                  resume_bytes[0] == 0x4Du && resume_bytes[1] == 0x85u && resume_bytes[2] == 0xEDu,
              "S6R3b resume @ 0x%08x starts with 'test r13, r13' (4d 85 ed)",
              mts::v314::render_rva::kGuiHandleInputResume);
    }

    // Verify USER32.dll!GetDoubleClickTime IAT slot RVA == 0x01d7dca8
    uint32_t found_dblclick_iat = 0;
    if (pe.imp_dir.VirtualAddress && pe.imp_dir.Size >= sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        uint32_t desc_rva = pe.imp_dir.VirtualAddress;
        for (;;) {
            IMAGE_IMPORT_DESCRIPTOR d{};
            if (!pe.read_rva(desc_rva, &d, sizeof(d)) || d.Name == 0) break;
            const std::string dll = pe.read_cstr(d.Name);
            if (_stricmp(dll.c_str(), "USER32.dll") == 0 && d.OriginalFirstThunk != 0 && d.FirstThunk != 0) {
                for (uint32_t idx = 0;; ++idx) {
                    const uint64_t oft = pe.read_u64(d.OriginalFirstThunk + idx * 8u);
                    if (oft == 0) break;
                    if ((oft & 0x8000000000000000ULL) != 0) continue;
                    const std::string fn = pe.read_cstr(static_cast<uint32_t>(oft) + 2u);
                    if (fn == "GetDoubleClickTime") {
                        found_dblclick_iat = d.FirstThunk + idx * 8u;
                        break;
                    }
                }
            }
            desc_rva += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }
    }
    CHECK(found_dblclick_iat == mts::v314::render_rva::kIatGetDoubleClickTime,
          "IAT slot USER32.dll!GetDoubleClickTime RVA == 0x%08x (got 0x%08x)",
          mts::v314::render_rva::kIatGetDoubleClickTime, found_dblclick_iat);

    // Verify devirtualization helpers & CGalacticObjectMapIcon vtable opcodes
    struct BytesCheck {
        const char* name;
        uint32_t rva;
        const uint8_t bytes[8];
        size_t len;
    };
    const BytesCheck kStubChecks[] = {
        { "kGuiObjIsVisible",     mts::v314::render_rva::kGuiObjIsVisible,     { 0x0f, 0xb6, 0x81, 0xb4, 0x00, 0x00, 0x00, 0xc3 }, 8 },
        { "kGuiObjChildrenVis",   mts::v314::render_rva::kGuiObjChildrenVis,   { 0x0f, 0xb6, 0x81, 0xf0, 0x00, 0x00, 0x00, 0xc3 }, 8 },
        { "kGuiRetTrue",          mts::v314::render_rva::kGuiRetTrue,          { 0xb0, 0x01, 0xc3 }, 3 },
        { "kGuiRetFalse",         mts::v314::render_rva::kGuiRetFalse,         { 0x32, 0xc0, 0xc3 }, 3 },
        { "kGuiRetZero32",        mts::v314::render_rva::kGuiRetZero32,        { 0x33, 0xc0, 0xc3 }, 3 },
        { "kGuiRetVoid",          mts::v314::render_rva::kGuiRetVoid,          { 0xc2, 0x00, 0x00 }, 3 },
        { "kGuiShouldRenderPtr",  mts::v314::render_rva::kGuiShouldRenderPtr,  { 0x48, 0x83, 0xb9, 0x40, 0x01, 0x00, 0x00, 0x00 }, 8 },
        { "kMapIconShouldCull",   mts::v314::render_rva::kMapIconShouldCull,   { 0x0f, 0xb6, 0x41, 0x10, 0xc3 }, 5 },
        { "kGalObjGetCullGroup",  mts::v314::render_rva::kGalObjGetCullGroup,  { 0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3 }, 6 },
    };
    for (const auto& sc : kStubChecks) {
        uint8_t buf[8] = {};
        CHECK(pe.read_rva(sc.rva, buf, sc.len) && std::memcmp(buf, sc.bytes, sc.len) == 0,
              "Devirt helper %s @ 0x%08x exact opcodes", sc.name, sc.rva);
    }

    const uint64_t gal_v30 = pe.read_u64(mts::v314::render_rva::kGalObjMapIconVtable + 0x30u);
    const uint64_t gal_v60 = pe.read_u64(mts::v314::render_rva::kGalObjMapIconVtable + 0x60u);
    CHECK(gal_v30 == pe.image_base + mts::v314::render_rva::kGalObjGetCullGroup,
          "CGalacticObjectMapIcon::vt[+0x30] == kGalObjGetCullGroup (0x%08x)",
          mts::v314::render_rva::kGalObjGetCullGroup);
    CHECK(gal_v60 == pe.image_base + mts::v314::render_rva::kMapIconShouldCull,
          "CGalacticObjectMapIcon::vt[+0x60] == kMapIconShouldCull (0x%08x)",
          mts::v314::render_rva::kMapIconShouldCull);

    // Verify S6R7 v3.14 AdvanceTick subtick counter [gs+8] and CCamera lock-on offsets (+0x288/+0x28c -> idler +0x470/+0x474)
    {
        uint8_t adv_inc[3] = {};
        CHECK(pe.read_rva(0x00165ed0u, adv_inc, 3) &&
                  adv_inc[0] == 0xffu && adv_inc[1] == 0x47u && adv_inc[2] == 0x08u,
              "v3.14 AdvanceTick @ 0x00165ed0 executes 'inc dword ptr [rdi + 0x08]'");

        uint8_t cam_lock_bytes[32] = {};
        CHECK(pe.read_rva(0x00c286d2u, cam_lock_bytes, sizeof(cam_lock_bytes)) &&
                  cam_lock_bytes[0] == 0x8bu && cam_lock_bytes[1] == 0x89u &&
                  cam_lock_bytes[2] == 0x88u && cam_lock_bytes[3] == 0x02u &&
                  cam_lock_bytes[18] == 0x8bu && cam_lock_bytes[19] == 0x93u &&
                  cam_lock_bytes[20] == 0x8cu && cam_lock_bytes[21] == 0x02u,
              "v3.14 CCamera lock-on @ 0x00c286d2 reads +0x288 / +0x28c (idler +0x470 / +0x474)");
    }
}

// ============================================================================
// Test 1: S6R2a CMapIconManager::CullIcons bit-exact parity (4 v3.14 groups)
// ============================================================================

struct alignas(8) FakeMapIcon {
    uintptr_t* vtable;
    uint8_t    pad08[8];
    uint8_t    should_cull; // +0x10
    uint8_t    pad11[0x63];
    uint8_t    clustered;   // +0x74 (v3.14 verified offset!)
    uint8_t    pad75[3];
    int32_t    group;
    float      rect[4];
};
static_assert(offsetof(FakeMapIcon, should_cull) == 0x10);
static_assert(offsetof(FakeMapIcon, clustered)   == mts::v314::render_rva::kIconClusteredOff);

uint8_t __fastcall fake_should_cull_fast(void* p) {
    return static_cast<FakeMapIcon*>(p)->should_cull;
}
uint8_t __fastcall fake_should_cull_custom(void* p) {
    return static_cast<FakeMapIcon*>(p)->should_cull;
}
int32_t __fastcall fake_gal_group_4(void*) {
    return 4; // v3.14 CGalacticObjectMapIcon skip group!
}
int32_t __fastcall fake_get_group(void* p) {
    return static_cast<FakeMapIcon*>(p)->group;
}
void __fastcall fake_get_rect(void* p, float* out4) {
    std::memcpy(out4, static_cast<FakeMapIcon*>(p)->rect, 16);
}

struct AppliedClusterSnap {
    int32_t count;
    float   bx, by, bw, bh;
    std::vector<void*> icons;
};

std::vector<AppliedClusterSnap> g_ref_applied;
std::vector<AppliedClusterSnap> g_opt_applied;

void __fastcall record_ref_cluster(mts::v314::S6IconCluster* c) {
    if (c->count <= 1) {
        if (c->count == 1) {
            static_cast<uint8_t*>(c->entries[0].icon)[mts::v314::render_rva::kIconClusteredOff] = 0u;
        }
        return;
    }
    AppliedClusterSnap snap{};
    snap.count = c->count;
    snap.bx = c->bx; snap.by = c->by; snap.bw = c->bw; snap.bh = c->bh;
    for (int32_t i = 0; i < c->count; ++i) {
        snap.icons.push_back(c->entries[i].icon);
        static_cast<uint8_t*>(c->entries[i].icon)[mts::v314::render_rva::kIconClusteredOff] = 1u;
    }
    g_ref_applied.push_back(std::move(snap));
}

void __fastcall record_opt_cluster(mts::v314::S6IconCluster* c) {
    AppliedClusterSnap snap{};
    snap.count = c->count;
    snap.bx = c->bx; snap.by = c->by; snap.bw = c->bw; snap.bh = c->bh;
    for (int32_t i = 0; i < c->count; ++i) {
        snap.icons.push_back(c->entries[i].icon);
        static_cast<uint8_t*>(c->entries[i].icon)[mts::v314::render_rva::kIconClusteredOff] = 1u;
    }
    g_opt_applied.push_back(std::move(snap));
}

void vanilla_recompute_bounds(mts::v314::S6IconCluster& c) {
    if (c.count == 1) {
        c.bx = c.entries[0].x; c.by = c.entries[0].y;
        c.bw = c.entries[0].w; c.bh = c.entries[0].h;
    } else {
        float max_w = 0.0f, sum_h = 0.0f, sum_cx = 0.0f, sum_cy = 0.0f;
        for (int32_t i = 0; i < c.count; ++i) {
            sum_h += c.entries[i].h;
            if (c.entries[i].w > max_w) max_w = c.entries[i].w;
            sum_cx += c.entries[i].x + c.entries[i].w * 0.5f;
            sum_cy += c.entries[i].y + c.entries[i].h * 0.5f;
        }
        const float nf = static_cast<float>(c.count);
        c.bx = (sum_cx / nf) - max_w * 0.5f;
        c.by = (sum_cy / nf) - sum_h * 0.5f;
        c.bw = max_w;
        c.bh = sum_h;
    }
}

void vanilla_cull_icons_ref(uint8_t* const* icons, int32_t count) {
    for (int32_t i = 0; i < count; ++i) icons[i][mts::v314::render_rva::kIconClusteredOff] = 0u;
    std::vector<mts::v314::S6IconCluster> clusters(static_cast<size_t>(count));

    for (uint32_t g = 0; g < mts::v314::render_rva::kMapIconCullGroups; ++g) {
        int32_t nc = 0;
        for (int32_t i = 0; i < count; ++i) {
            auto* icon = icons[i];
            auto* vt = *reinterpret_cast<uintptr_t**>(icon);
            auto fn_sc = reinterpret_cast<uint8_t(__fastcall*)(void*)>(vt[0x60 / 8]);
            if (!fn_sc(icon)) continue;
            auto fn_gr = reinterpret_cast<int32_t(__fastcall*)(void*)>(vt[0x30 / 8]);
            if (static_cast<uint32_t>(fn_gr(icon)) != g) continue;
            float r[4];
            auto fn_rc = reinterpret_cast<void(__fastcall*)(void*, float*)>(vt[0x40 / 8]);
            fn_rc(icon, r);

            bool placed = false;
            for (int32_t k = 0; k < nc; ++k) {
                auto& c = clusters[k];
                if (c.count >= 32) continue;
                if (!(c.bx > r[0] + r[2] || r[0] > c.bx + c.bw ||
                      c.by > r[1] + r[3] || r[1] > c.by + c.bh)) {
                    c.entries[c.count++] = { icon, r[0], r[1], r[2], r[3] };
                    vanilla_recompute_bounds(c);
                    placed = true;
                    break;
                }
            }
            if (!placed) {
                auto& c = clusters[nc++];
                c.count = 1;
                c.entries[0] = { icon, r[0], r[1], r[2], r[3] };
                c.bx = r[0]; c.by = r[1]; c.bw = r[2]; c.bh = r[3];
            }
        }

        if (nc > 1) {
            bool merged = true;
            while (merged) {
                merged = false;
                for (int32_t i = nc - 1; i > 0; --i) {
                    auto& ci = clusters[i];
                    if (ci.count == 0) continue;
                    for (int32_t j = 0; j < i; ++j) {
                        auto& cj = clusters[j];
                        if (cj.count + ci.count > 32) continue;
                        if (!(cj.bx > ci.bx + ci.bw || ci.bx > cj.bx + cj.bw ||
                              cj.by > ci.by + ci.bh || ci.by > cj.by + cj.bh)) {
                            for (int32_t e = 0; e < ci.count && cj.count < 32; ++e) {
                                cj.entries[cj.count++] = ci.entries[e];
                            }
                            vanilla_recompute_bounds(cj);
                            ci.count = 0;
                            ci.bx = ci.by = ci.bw = ci.bh = 0.0f;
                            merged = true;
                            break;
                        }
                    }
                }
            }
        }
        for (int32_t k = 0; k < nc; ++k) {
            record_ref_cluster(&clusters[k]);
        }
    }
}

void test_s6r2a_cull_icons() {
    uintptr_t vt_gal[16] = {};
    vt_gal[0x30 / 8] = reinterpret_cast<uintptr_t>(&fake_gal_group_4);
    vt_gal[0x40 / 8] = reinterpret_cast<uintptr_t>(&fake_get_rect);
    vt_gal[0x60 / 8] = reinterpret_cast<uintptr_t>(&fake_should_cull_fast);

    uintptr_t vt_norm[16] = {};
    vt_norm[0x30 / 8] = reinterpret_cast<uintptr_t>(&fake_get_group);
    vt_norm[0x40 / 8] = reinterpret_cast<uintptr_t>(&fake_get_rect);
    vt_norm[0x60 / 8] = reinterpret_cast<uintptr_t>(&fake_should_cull_fast);

    uintptr_t vt_custom[16] = {};
    vt_custom[0x30 / 8] = reinterpret_cast<uintptr_t>(&fake_get_group);
    vt_custom[0x40 / 8] = reinterpret_cast<uintptr_t>(&fake_get_rect);
    vt_custom[0x60 / 8] = reinterpret_cast<uintptr_t>(&fake_should_cull_custom);

    constexpr int32_t kN = 5000;
    std::vector<FakeMapIcon> pool(kN);
    std::vector<uint8_t*>    ptrs(kN);
    uint32_t rng = 0x13579BDFu;

    for (int32_t i = 0; i < kN; ++i) {
        auto& ic = pool[i];
        std::memset(&ic, 0, sizeof(ic));
        ic.clustered = 1u;
        if (i < 3500) {
            ic.vtable      = vt_gal;
            ic.should_cull = 1u;
            ic.group       = 4;
        } else {
            ic.vtable      = (i % 5 == 0) ? vt_custom : vt_norm;
            ic.should_cull = ((xorshift32(rng) % 10u) != 0u) ? 1u : 0u;
            ic.group       = static_cast<int32_t>(xorshift32(rng) % 4u);
            if (i < 4200) {
                const int32_t cid = static_cast<int32_t>(xorshift32(rng) % 12u);
                ic.rect[0] = static_cast<float>(cid * 100) + static_cast<float>(xorshift32(rng) % 40u);
                ic.rect[1] = static_cast<float>((cid % 4) * 100) + static_cast<float>(xorshift32(rng) % 40u);
                ic.rect[2] = 24.0f + static_cast<float>(xorshift32(rng) % 20u);
                ic.rect[3] = 16.0f + static_cast<float>(xorshift32(rng) % 14u);
            } else {
                ic.rect[0] = static_cast<float>(i * 60);
                ic.rect[1] = static_cast<float>(i * 45);
                ic.rect[2] = 18.0f;
                ic.rect[3] = 12.0f;
            }
        }
        ptrs[i] = reinterpret_cast<uint8_t*>(&ic);
    }

    g_ref_applied.clear();
    vanilla_cull_icons_ref(ptrs.data(), kN);
    std::vector<uint8_t> ref_flags(kN);
    for (int32_t i = 0; i < kN; ++i) {
        ref_flags[i] = pool[i].clustered;
        pool[i].clustered = 1u;
    }

    mts::v314::S6CullIconsScratch scratch{};
    mts::v314::S6CullIconsCallbacks cb{};
    cb.fn_should_cull_fast = reinterpret_cast<uintptr_t>(&fake_should_cull_fast);
    cb.fn_gal_group_fast   = reinterpret_cast<uintptr_t>(&fake_gal_group_4);
    cb.apply_cluster       = &record_opt_cluster;

    mts::v314::S6CullIconsMetrics met{};
    g_opt_applied.clear();
    mts::v314::s6_cull_icons_core(ptrs.data(), kN, scratch, cb, &met);

    CHECK(met.icons_scanned == static_cast<uint64_t>(kN), "S6R2a scanned all 5000 icons");
    CHECK(met.gal_icons_skipped == 3500u, "S6R2a fast-skipped all 3500 grp==4 GalacticObjMapIcons");
    CHECK(met.singletons_elided > 500u, "S6R2a elided singleton ApplyCluster calls");
    CHECK(g_ref_applied.size() == g_opt_applied.size() && g_opt_applied.size() > 20u,
          "S6R2a cluster count matches vanilla 4-pass");

    bool exact = (g_ref_applied.size() == g_opt_applied.size());
    for (size_t k = 0; exact && k < g_ref_applied.size(); ++k) {
        const auto& a = g_ref_applied[k];
        const auto& b = g_opt_applied[k];
        if (a.count != b.count || a.icons != b.icons ||
            std::memcmp(&a.bx, &b.bx, 4) != 0 ||
            std::memcmp(&a.by, &b.by, 4) != 0 ||
            std::memcmp(&a.bw, &b.bw, 4) != 0 ||
            std::memcmp(&a.bh, &b.bh, 4) != 0) {
            exact = false;
        }
    }
    CHECK(exact, "S6R2a clusters & HotClusterBox AABBs 100%% bit-identical to vanilla");

    bool flags_ok = true;
    for (int32_t i = 0; i < kN; ++i) {
        if (pool[i].clustered != ref_flags[i]) {
            flags_ok = false;
            break;
        }
    }
    CHECK(flags_ok, "S6R2a icon[0x74] flags 100%% identical to vanilla");

    const void* prev_c = scratch.clusters.data();
    const void* prev_b = scratch.boxes.data();
    g_opt_applied.clear();
    mts::v314::s6_cull_icons_core(ptrs.data(), kN, scratch, cb, &met);
    CHECK(scratch.clusters.data() == prev_c && scratch.boxes.data() == prev_b,
          "S6R2a persistent scratch zero heap realloc on frame 2");
}

// ============================================================================
// Test 2: S6R1 + S6R1v4 CollectRenderObjects & Giant-Container Mirror (v3.14 offsets)
// ============================================================================

struct alignas(8) FakeCArray {
    uint64_t pad00;
    void**   data; // +0x08
    int32_t  cap;  // +0x10
    int32_t  size; // +0x14
    std::vector<void*> backing;

    void init(int32_t initial_cap) {
        backing.assign(static_cast<size_t>(initial_cap), nullptr);
        data = backing.data();
        cap  = initial_cap;
        size = 0;
    }
};
static_assert(offsetof(FakeCArray, data) == 0x08);
static_assert(offsetof(FakeCArray, cap)  == 0x10);
static_assert(offsetof(FakeCArray, size) == 0x14);

void __fastcall fake_carray_push_slow(void* arr_p, void** elem) {
    auto* a = static_cast<FakeCArray*>(arr_p);
    int32_t new_cap = (a->cap > 0) ? (a->cap * 2) : 8;
    a->backing.resize(static_cast<size_t>(new_cap));
    a->data = a->backing.data();
    a->cap  = new_cap;
    a->data[a->size++] = *elem;
}

struct alignas(8) FakeGuiNode {
    uintptr_t*   vtable;       // +0x00
    uint8_t      pad08[0x3e];
    uint8_t      always_hover; // +0x46
    uint8_t      pad47[0x0d];
    float        lx, ly;       // +0x54, +0x58
    float        gx, gy;       // +0x5c, +0x60
    uint32_t     pad64;
    FakeGuiNode* prev;         // +0x68
    FakeGuiNode* next;         // +0x70
    FakeGuiNode* child;        // +0x78
    FakeGuiNode* last_child;   // +0x80
    FakeGuiNode* parent;       // +0x88
    uint64_t     hover_tag;    // +0x90
    uint8_t      pad98[0x08];
    int32_t      scissor[4];   // +0xa0
    int32_t      clip_mode;    // +0xb0 (0=inherit, 1=intersect, 2=reset)
    uint8_t      visible;      // +0xb4
    uint8_t      padb5;
    uint8_t      has_scissor;  // +0xb6
    uint8_t      padb7[0x39];
    uint8_t      children_vis; // +0xf0
    uint8_t      padf1[0x4f];
    uint64_t     render_res;   // +0x140
    float        hit_ret;
};
static_assert(offsetof(FakeGuiNode, always_hover) == mts::v314::render_rva::kGuiObjAlwaysHoverOff);
static_assert(offsetof(FakeGuiNode, lx)           == mts::v314::render_rva::kGuiObjLocalPosOff);
static_assert(offsetof(FakeGuiNode, gx)           == mts::v314::render_rva::kGuiObjGlobalPosOff);
static_assert(offsetof(FakeGuiNode, prev)         == mts::v314::render_rva::kGuiObjPrevSiblingOff);
static_assert(offsetof(FakeGuiNode, next)         == mts::v314::render_rva::kGuiObjNextSiblingOff);
static_assert(offsetof(FakeGuiNode, child)        == mts::v314::render_rva::kGuiObjFirstChildOff);
static_assert(offsetof(FakeGuiNode, last_child)   == mts::v314::render_rva::kGuiObjLastChildOff);
static_assert(offsetof(FakeGuiNode, parent)       == mts::v314::render_rva::kGuiObjParentOff);
static_assert(offsetof(FakeGuiNode, hover_tag)    == mts::v314::render_rva::kGuiObjHoverTagOff);
static_assert(offsetof(FakeGuiNode, scissor)      == mts::v314::render_rva::kGuiObjScissorOff);
static_assert(offsetof(FakeGuiNode, clip_mode)    == mts::v314::render_rva::kGuiObjClipModeOff);
static_assert(offsetof(FakeGuiNode, visible)      == mts::v314::render_rva::kGuiObjVisibleOff);
static_assert(offsetof(FakeGuiNode, has_scissor)  == mts::v314::render_rva::kGuiObjHasScissorOff);
static_assert(offsetof(FakeGuiNode, children_vis) == mts::v314::render_rva::kGuiObjChildrenVisOff);
static_assert(offsetof(FakeGuiNode, render_res)   == mts::v314::render_rva::kGuiObjRenderPtrOff);

uint8_t  __fastcall gui_is_vis_fast(void* p) { return static_cast<FakeGuiNode*>(p)->visible; }
uint8_t  __fastcall gui_is_vis_custom(void* p) { return static_cast<FakeGuiNode*>(p)->visible; }
uint8_t  __fastcall gui_cvis_fast(void* p) { return static_cast<FakeGuiNode*>(p)->children_vis; }
uint8_t  __fastcall gui_ret_true(void*) { return 1u; }
uint8_t  __fastcall gui_ret_false(void*) { return 0u; }
uint32_t __fastcall gui_ret_zero32(void*) { return 0u; }
uint8_t  __fastcall gui_sr_ptr(void* p) { return static_cast<FakeGuiNode*>(p)->render_res != 0u ? 1u : 0u; }
float    __fastcall gui_hit_test(void* p, uint64_t, const void*, void*, const void*, uint8_t) {
    return static_cast<FakeGuiNode*>(p)->hit_ret;
}

mts::v314::S6SiblingMirrorTable* g_reentrant_tbl    = nullptr;
void*                            g_reentrant_parent = nullptr;
uint32_t                         g_reentrant_hits   = 0u;
float __fastcall gui_hit_test_reentrant(void* p, uint64_t a2, const void* a3, void* a4, const void* a5, uint8_t a6) {
    if (g_reentrant_tbl && g_reentrant_parent && ++g_reentrant_hits == 5u) {
        mts::v314::s6_mirror_invalidate_parent(*g_reentrant_tbl, g_reentrant_parent, false);
    }
    return gui_hit_test(p, a2, a3, a4, a5, a6);
}

void fake_8slice_prescan_dispatch(
    uint8_t* const*                   siblings,
    uint8_t*                          vis_mask,
    uint32_t                          count,
    const mts::v314::S6GuiCollectCallbacks& cb,
    void*)
{
    for (uint32_t w = 0u; w < 8u; ++w) {
        const uint32_t b = static_cast<uint32_t>((static_cast<uint64_t>(count) * w) / 8u);
        const uint32_t e = static_cast<uint32_t>((static_cast<uint64_t>(count) * (w + 1u)) / 8u);
        if (b < e) {
            mts::v314::s6_prescan_siblings_slice(siblings, vis_mask, b, e, cb);
        }
    }
}

void fake_8slice_subtree_prescan_dispatch(
    const mts::v314::S6FlatGuiNode*   nodes,
    uint8_t*                          vis_mask,
    uint32_t                          count,
    const mts::v314::S6GuiCollectCallbacks& cb,
    void*)
{
    for (uint32_t w = 0u; w < 8u; ++w) {
        const uint32_t b = static_cast<uint32_t>((static_cast<uint64_t>(count) * w) / 8u);
        const uint32_t e = static_cast<uint32_t>((static_cast<uint64_t>(count) * (w + 1u)) / 8u);
        if (b < e) {
            mts::v314::s6_prescan_subtree_slice(nodes, vis_mask, b, e, cb);
        }
    }
}

void vanilla_collect_ref(
    uint8_t*       gfx,
    const float*   parent_mat,
    FakeGuiNode*   first_node,
    const int32_t* clip_rect,
    FakeCArray*    out_render,
    FakeCArray*    out_hover,
    FakeCArray*    out_extra,
    uint32_t*      vis_counter)
{
    if (!first_node) return;
    for (FakeGuiNode* n = first_node; n != nullptr; n = n->next) {
        auto* vt = n->vtable;
        uint8_t vis = reinterpret_cast<uint8_t(__fastcall*)(void*)>(vt[0x78 / 8])(n);
        bool cvis = false;
        if (n->child != nullptr) {
            cvis = reinterpret_cast<uint8_t(__fastcall*)(void*)>(
                vt[mts::v314::render_rva::kGuiObjVfnChildrenVis / 8])(n) != 0u;
        }
        if (!vis && !cvis) continue;

        float lmat[16];
        std::memcpy(lmat, parent_mat, 64);
        lmat[12] = parent_mat[12] + n->lx;
        lmat[13] = parent_mat[13] + n->ly;
        lmat[14] = 0.0f;
        lmat[15] = 1.0f;
        n->gx = lmat[12];
        n->gy = lmat[13];

        if (vis) {
            ++(*vis_counter);
            if (clip_rect != nullptr && first_node->clip_mode != 2) {
                int32_t r[4];
                if (n->clip_mode == 1) {
                    r[0] = n->scissor[0] < clip_rect[0] ? clip_rect[0] : n->scissor[0];
                    r[1] = n->scissor[1] < clip_rect[1] ? clip_rect[1] : n->scissor[1];
                    r[2] = n->scissor[2] < clip_rect[2] ? n->scissor[2] : clip_rect[2];
                    r[3] = n->scissor[3] < clip_rect[3] ? n->scissor[3] : clip_rect[3];
                } else {
                    std::memcpy(r, clip_rect, 16);
                }
                n->has_scissor = 1u;
                std::memcpy(n->scissor, r, 16);
            }
            if (reinterpret_cast<uint8_t(__fastcall*)(void*)>(vt[0x60 / 8])(n)) {
                (void)reinterpret_cast<uint32_t(__fastcall*)(void*)>(vt[0x48 / 8])(n);
                void* p = n;
                if (out_render->size < out_render->cap) out_render->data[out_render->size++] = p;
                else fake_carray_push_slow(out_render, &p);
            }
            if (out_extra && n->hover_tag != 0u) {
                void* p = n;
                if (out_extra->size < out_extra->cap) out_extra->data[out_extra->size++] = p;
                else fake_carray_push_slow(out_extra, &p);
            }
            if (out_hover && n->hover_tag != 0u) {
                uint8_t clipped = 0u;
                if (n->has_scissor) {
                    const int32_t mx_i = static_cast<int32_t>(
                        *reinterpret_cast<const float*>(gfx + mts::v314::render_rva::kGuiGfxMouseXOff));
                    const float mx_f = (static_cast<float>(mx_i) * (*reinterpret_cast<const float*>(gfx + mts::v314::render_rva::kGuiGfxScaleXOff)) /
                        static_cast<float>(*reinterpret_cast<const int32_t*>(gfx + mts::v314::render_rva::kGuiGfxWidthOff))) *
                        static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(gfx + mts::v314::render_rva::kGuiGfxVpXOff))) +
                        static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(gfx + mts::v314::render_rva::kGuiGfxOffXOff)));
                    const int32_t my_i = static_cast<int32_t>(
                        *reinterpret_cast<const float*>(gfx + mts::v314::render_rva::kGuiGfxMouseYOff));
                    const float my_f = (static_cast<float>(my_i) * (*reinterpret_cast<const float*>(gfx + mts::v314::render_rva::kGuiGfxScaleYOff)) /
                        static_cast<float>(*reinterpret_cast<const int32_t*>(gfx + mts::v314::render_rva::kGuiGfxHeightOff))) *
                        static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(gfx + mts::v314::render_rva::kGuiGfxVpYOff))) +
                        static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(gfx + mts::v314::render_rva::kGuiGfxOffYOff)));
                    const int32_t sx = static_cast<int32_t>(mx_f);
                    const int32_t sy = static_cast<int32_t>(my_f);
                    if (sx < n->scissor[0] || sx >= n->scissor[2] || sy < n->scissor[1] || sy > n->scissor[3]) {
                        clipped = 1u;
                    }
                }
                if (n->always_hover) {
                    void* p = n;
                    if (out_hover->size < out_hover->cap) out_hover->data[out_hover->size++] = p;
                    else fake_carray_push_slow(out_hover, &p);
                } else if (!clipped) {
                    float res = reinterpret_cast<float(__fastcall*)(void*, uint64_t, const void*, void*, const void*, uint8_t)>(
                        vt[0x90 / 8])(n, 0, nullptr, nullptr, nullptr, clipped);
                    if (!(res == 0.0f)) {
                        void* p = n;
                        if (out_hover->size < out_hover->cap) out_hover->data[out_hover->size++] = p;
                        else fake_carray_push_slow(out_hover, &p);
                    }
                }
            }
        }
        if (cvis) {
            int32_t cbuf[4];
            const int32_t* cclip = clip_rect;
            if (n->clip_mode == 2) cclip = nullptr;
            else if (n->clip_mode == 1) {
                std::memcpy(cbuf, n->scissor, 16);
                if (clip_rect) {
                    if (cbuf[0] < clip_rect[0]) cbuf[0] = clip_rect[0];
                    if (cbuf[1] < clip_rect[1]) cbuf[1] = clip_rect[1];
                    if (cbuf[2] > clip_rect[2]) cbuf[2] = clip_rect[2];
                    if (cbuf[3] > clip_rect[3]) cbuf[3] = clip_rect[3];
                }
                cclip = cbuf;
            }
            vanilla_collect_ref(gfx, lmat, n->child, cclip, out_render, out_hover, out_extra, vis_counter);
        }
    }
}

void test_s6r1_collect_render_objects() {
    uintptr_t vt_std[0x300 / 8] = {};
    vt_std[0x48 / 8] = reinterpret_cast<uintptr_t>(&gui_ret_zero32);
    vt_std[0x60 / 8] = reinterpret_cast<uintptr_t>(&gui_ret_true);
    vt_std[0x78 / 8] = reinterpret_cast<uintptr_t>(&gui_is_vis_fast);
    vt_std[0x90 / 8] = reinterpret_cast<uintptr_t>(&gui_hit_test);
    vt_std[mts::v314::render_rva::kGuiObjVfnChildrenVis / 8] = reinterpret_cast<uintptr_t>(&gui_cvis_fast);

    uintptr_t vt_alt[0x300 / 8] = {};
    vt_alt[0x48 / 8] = reinterpret_cast<uintptr_t>(&gui_ret_zero32);
    vt_alt[0x60 / 8] = reinterpret_cast<uintptr_t>(&gui_sr_ptr);
    vt_alt[0x78 / 8] = reinterpret_cast<uintptr_t>(&gui_is_vis_custom);
    vt_alt[0x90 / 8] = reinterpret_cast<uintptr_t>(&gui_hit_test);
    vt_alt[mts::v314::render_rva::kGuiObjVfnChildrenVis / 8] = reinterpret_cast<uintptr_t>(&gui_ret_true);

    uintptr_t vt_norender[0x300 / 8] = {};
    vt_norender[0x48 / 8] = reinterpret_cast<uintptr_t>(&gui_ret_zero32);
    vt_norender[0x60 / 8] = reinterpret_cast<uintptr_t>(&gui_ret_false);
    vt_norender[0x78 / 8] = reinterpret_cast<uintptr_t>(&gui_is_vis_fast);
    vt_norender[0x90 / 8] = reinterpret_cast<uintptr_t>(&gui_hit_test);
    vt_norender[mts::v314::render_rva::kGuiObjVfnChildrenVis / 8] = reinterpret_cast<uintptr_t>(&gui_cvis_fast);

    constexpr int kRoots = 4000;
    constexpr int kTotal = kRoots * 3;
    std::vector<FakeGuiNode> nodes_ref(kTotal);
    std::vector<FakeGuiNode> nodes_opt(kTotal);

    uint32_t rng = 0xCAFEBABEu;
    for (int i = 0; i < kRoots; ++i) {
        auto& r  = nodes_ref[i * 3 + 0];
        auto& c1 = nodes_ref[i * 3 + 1];
        auto& c2 = nodes_ref[i * 3 + 2];
        std::memset(&r,  0, sizeof(r));
        std::memset(&c1, 0, sizeof(c1));
        std::memset(&c2, 0, sizeof(c2));

        const uint32_t rv = xorshift32(rng);
        r.vtable       = (i % 17 == 0) ? vt_alt : ((i % 19 == 0) ? vt_norender : vt_std);
        r.visible      = ((rv % 100u) < 15u) ? 1u : 0u;
        r.children_vis = ((rv % 100u) < 12u) ? 1u : 0u;
        r.lx           = static_cast<float>(i % 1920);
        r.ly           = static_cast<float>((i * 3) % 1080);
        r.clip_mode    = static_cast<int32_t>(i % 3);
        r.scissor[0]   = 100; r.scissor[1] = 100; r.scissor[2] = 1500; r.scissor[3] = 900;
        r.hover_tag    = (i % 4 == 0) ? 1u : 0u;
        r.always_hover = (i % 23 == 0) ? 1u : 0u;
        r.render_res   = (i % 2 == 0) ? 1u : 0u;
        r.hit_ret      = (i % 31 == 0) ? std::numeric_limits<float>::quiet_NaN()
                       : ((i % 5 == 0) ? 1.5f : 0.0f);

        c1.vtable = vt_std; c1.visible = 1u; c1.lx = 5.0f; c1.ly = -3.0f;
        c1.hover_tag = 1u; c1.hit_ret = (i % 7 == 0) ? 0.25f : 0.0f;
        c1.clip_mode = (i % 5 == 0) ? 1 : 0;
        c1.scissor[0] = 200; c1.scissor[1] = 150; c1.scissor[2] = 1400; c1.scissor[3] = 850;

        c2.vtable = vt_alt; c2.visible = (i % 2 == 0) ? 1u : 0u; c2.lx = 12.0f; c2.ly = 8.0f;
        c2.render_res = (i % 3 == 0) ? 1u : 0u;
        c2.hover_tag = 1u; c2.hit_ret = 0.0f;
    }

    nodes_opt = nodes_ref;
    auto link_tree = [](std::vector<FakeGuiNode>& v) {
        for (int i = 0; i < kRoots; ++i) {
            v[i * 3 + 0].next  = (i + 1 < kRoots) ? &v[(i + 1) * 3 + 0] : nullptr;
            v[i * 3 + 0].child = &v[i * 3 + 1];
            v[i * 3 + 1].next  = &v[i * 3 + 2];
            v[i * 3 + 1].child = nullptr;
            v[i * 3 + 2].next  = nullptr;
            v[i * 3 + 2].child = nullptr;
        }
    };
    link_tree(nodes_ref);
    link_tree(nodes_opt);

    alignas(16) uint8_t gfx[0x400] = {};
    *reinterpret_cast<int32_t*>(gfx + mts::v314::render_rva::kGuiGfxWidthOff)  = 1920;
    *reinterpret_cast<int32_t*>(gfx + mts::v314::render_rva::kGuiGfxHeightOff) = 1080;
    *reinterpret_cast<float*>(gfx + mts::v314::render_rva::kGuiGfxScaleXOff)   = 1.0f;
    *reinterpret_cast<float*>(gfx + mts::v314::render_rva::kGuiGfxScaleYOff)   = 1.0f;
    *reinterpret_cast<int32_t*>(gfx + mts::v314::render_rva::kGuiGfxVpYOff)    = 1080;
    *reinterpret_cast<int32_t*>(gfx + mts::v314::render_rva::kGuiGfxVpXOff)    = 1920;
    *reinterpret_cast<int32_t*>(gfx + mts::v314::render_rva::kGuiGfxOffXOff)   = 0;
    *reinterpret_cast<int32_t*>(gfx + mts::v314::render_rva::kGuiGfxOffYOff)   = 0;
    *reinterpret_cast<float*>(gfx + mts::v314::render_rva::kGuiGfxMouseXOff)   = 640.0f;
    *reinterpret_cast<float*>(gfx + mts::v314::render_rva::kGuiGfxMouseYOff)   = 420.0f;

    float root_mat[16] = {
        1,0,0,0, 0,1,0,0, 0,0,1,0, 10.0f, 20.0f, 0.0f, 1.0f
    };
    int32_t root_clip[4] = { 50, 50, 1800, 1000 };

    FakeCArray ref_r, ref_h, ref_e, opt_r, opt_h, opt_e;
    ref_r.init(16); ref_h.init(16); ref_e.init(16);
    opt_r.init(16); opt_h.init(16); opt_e.init(16);

    uint32_t ref_cnt = 0, opt_cnt = 0;
    vanilla_collect_ref(gfx, root_mat, &nodes_ref[0], root_clip, &ref_r, &ref_h, &ref_e, &ref_cnt);

    uint32_t dummy_const_b[3] = { 1, 2, 3 };
    mts::v314::S6GuiCollectCallbacks cb{};
    cb.fn_is_visible      = reinterpret_cast<uintptr_t>(&gui_is_vis_fast);
    cb.fn_children_vis    = reinterpret_cast<uintptr_t>(&gui_cvis_fast);
    cb.fn_ret_true        = reinterpret_cast<uintptr_t>(&gui_ret_true);
    cb.fn_ret_false       = reinterpret_cast<uintptr_t>(&gui_ret_false);
    cb.fn_ret_zero32      = reinterpret_cast<uintptr_t>(&gui_ret_zero32);
    cb.fn_should_render_p = reinterpret_cast<uintptr_t>(&gui_sr_ptr);
    cb.visible_counter    = &opt_cnt;
    cb.hit_const_a        = dummy_const_b;
    cb.hit_const_b        = dummy_const_b;
    cb.push_back_slow     = &fake_carray_push_slow;

    mts::v314::S6GuiCollectMetrics met{};
    mts::v314::s6_collect_render_objects_core(
        gfx, root_mat, reinterpret_cast<uint8_t*>(&nodes_opt[0]), root_clip,
        &opt_r, &opt_h, &opt_e, cb, &met);

    CHECK(ref_cnt == opt_cnt && ref_cnt > 500u, "S6R1 visible_counter matches vanilla");
    CHECK(met.nodes_skipped > 2500u, "S6R1 fast-skipped hidden sibling subtrees");
    CHECK(ref_r.size == opt_r.size && ref_r.size > 500, "S6R1 out_render count matches vanilla");
    CHECK(ref_h.size == opt_h.size && ref_h.size > 50,  "S6R1 out_hover count matches vanilla (incl NaN)");
    CHECK(ref_e.size == opt_e.size && ref_e.size > 200, "S6R1 out_extra count matches vanilla");

    auto check_indices = [&](const FakeCArray& a, const FakeCArray& b, const char* msg) {
        bool ok = (a.size == b.size);
        for (int32_t i = 0; ok && i < a.size; ++i) {
            ptrdiff_t idx_a = static_cast<FakeGuiNode*>(a.data[i]) - nodes_ref.data();
            ptrdiff_t idx_b = static_cast<FakeGuiNode*>(b.data[i]) - nodes_opt.data();
            if (idx_a != idx_b) ok = false;
        }
        CHECK(ok, msg);
    };
    check_indices(ref_r, opt_r, "S6R1 out_render sequence matches vanilla");
    check_indices(ref_h, opt_h, "S6R1 out_hover sequence matches vanilla");
    check_indices(ref_e, opt_e, "S6R1 out_extra sequence matches vanilla");

    bool fields_ok = true;
    for (int i = 0; i < kTotal; ++i) {
        if (std::memcmp(&nodes_ref[i].gx, &nodes_opt[i].gx, 8) != 0 ||
            nodes_ref[i].has_scissor != nodes_opt[i].has_scissor ||
            std::memcmp(nodes_ref[i].scissor, nodes_opt[i].scissor, 16) != 0) {
            fields_ok = false;
            break;
        }
    }
    CHECK(fields_ok, "S6R1 node screen coords & scissor rects match vanilla bit-for-bit");

    // Stage 6.5 S6R1v4: Direct-Sibling & Subtree Mirror + 8-Slice Parallel Pre-Scan Parity
    FakeGuiNode container_parent{};
    std::vector<FakeGuiNode> nodes_mir(kTotal);
    auto reset_mir_tree = [&](bool use_reentrant_hit) {
        std::memset(&container_parent, 0, sizeof(container_parent));
        uint32_t rng2 = 0xCAFEBABEu;
        for (int i = 0; i < kRoots; ++i) {
            auto& r  = nodes_mir[i * 3 + 0];
            auto& c1 = nodes_mir[i * 3 + 1];
            auto& c2 = nodes_mir[i * 3 + 2];
            std::memset(&r,  0, sizeof(r));
            std::memset(&c1, 0, sizeof(c1));
            std::memset(&c2, 0, sizeof(c2));
            const uint32_t rv = xorshift32(rng2);
            r.vtable       = (i % 17 == 0) ? vt_alt : ((i % 19 == 0) ? vt_norender : vt_std);
            r.visible      = ((rv % 100u) < 15u) ? 1u : 0u;
            r.children_vis = ((rv % 100u) < 12u) ? 1u : 0u;
            r.lx           = static_cast<float>(i % 1920);
            r.ly           = static_cast<float>((i * 3) % 1080);
            r.clip_mode    = static_cast<int32_t>(i % 3);
            r.scissor[0]   = 100; r.scissor[1] = 100; r.scissor[2] = 1500; r.scissor[3] = 900;
            r.hover_tag    = (i % 4 == 0) ? 1u : 0u;
            r.always_hover = (i % 23 == 0) ? 1u : 0u;
            r.render_res   = (i % 2 == 0) ? 1u : 0u;
            r.hit_ret      = (i % 31 == 0) ? std::numeric_limits<float>::quiet_NaN()
                           : ((i % 5 == 0) ? 1.5f : 0.0f);
            c1.vtable = vt_std; c1.visible = 1u; c1.lx = 5.0f; c1.ly = -3.0f;
            c1.hover_tag = 1u; c1.hit_ret = (i % 7 == 0) ? 0.25f : 0.0f;
            c1.clip_mode = (i % 5 == 0) ? 1 : 0;
            c1.scissor[0] = 200; c1.scissor[1] = 150; c1.scissor[2] = 1400; c1.scissor[3] = 850;
            c2.vtable = vt_alt; c2.visible = (i % 2 == 0) ? 1u : 0u; c2.lx = 12.0f; c2.ly = 8.0f;
            c2.render_res = (i % 3 == 0) ? 1u : 0u;
            c2.hover_tag = 1u; c2.hit_ret = 0.0f;
        }
        link_tree(nodes_mir);
        container_parent.child      = &nodes_mir[0];
        container_parent.last_child = &nodes_mir[(kRoots - 1) * 3];
        for (int i = 0; i < kRoots; ++i) {
            nodes_mir[i * 3 + 0].parent     = &container_parent;
            nodes_mir[i * 3 + 0].last_child = &nodes_mir[i * 3 + 2];
            nodes_mir[i * 3 + 1].parent     = &nodes_mir[i * 3 + 0];
            nodes_mir[i * 3 + 2].parent     = &nodes_mir[i * 3 + 0];
        }
        vt_std[0x90 / 8] = reinterpret_cast<uintptr_t>(use_reentrant_hit ? &gui_hit_test_reentrant : &gui_hit_test);
    };

    mts::v314::S6SiblingMirrorTable mirror_tbl{};
    mirror_tbl.prescan_dispatch         = &fake_8slice_prescan_dispatch;
    mirror_tbl.subtree_prescan_dispatch = &fake_8slice_subtree_prescan_dispatch;

    auto run_mir_frame = [&](bool use_reentrant_hit, const char* tag) {
        reset_mir_tree(use_reentrant_hit);
        FakeCArray mr, mh, me;
        mr.init(16); mh.init(16); me.init(16);
        uint32_t mcnt = 0;
        cb.visible_counter = &mcnt;
        mts::v314::S6GuiCollectMetrics mmet{};
        mts::v314::s6_collect_render_objects_core(
            gfx, root_mat, reinterpret_cast<uint8_t*>(&nodes_mir[0]), root_clip,
            &mr, &mh, &me, cb, &mmet, &mirror_tbl);

        bool seq_ok = (mcnt == ref_cnt && mr.size == ref_r.size && mh.size == ref_h.size && me.size == ref_e.size);
        for (int32_t i = 0; seq_ok && i < mr.size; ++i) {
            if ((static_cast<FakeGuiNode*>(mr.data[i]) - nodes_mir.data()) !=
                (static_cast<FakeGuiNode*>(ref_r.data[i]) - nodes_ref.data())) seq_ok = false;
        }
        for (int32_t i = 0; seq_ok && i < mh.size; ++i) {
            if ((static_cast<FakeGuiNode*>(mh.data[i]) - nodes_mir.data()) !=
                (static_cast<FakeGuiNode*>(ref_h.data[i]) - nodes_ref.data())) seq_ok = false;
        }
        for (int32_t i = 0; seq_ok && i < me.size; ++i) {
            if ((static_cast<FakeGuiNode*>(me.data[i]) - nodes_mir.data()) !=
                (static_cast<FakeGuiNode*>(ref_e.data[i]) - nodes_ref.data())) seq_ok = false;
        }
        for (int i = 0; seq_ok && i < kTotal; ++i) {
            if (std::memcmp(&nodes_ref[i].gx, &nodes_mir[i].gx, 8) != 0 ||
                nodes_ref[i].has_scissor != nodes_mir[i].has_scissor ||
                std::memcmp(nodes_ref[i].scissor, nodes_mir[i].scissor, 16) != 0) {
                seq_ok = false;
            }
        }
        CHECK(seq_ok, tag);
    };

    run_mir_frame(false, "S6R1v4 Frame 1 promote matches vanilla bit-for-bit");
    CHECK(mirror_tbl.active_count.load() == 1u && mirror_tbl.subtree_active_count.load() == 1u,
          "S6R1v4 Frame 1 promoted giant parent in Subtree mode");

    run_mir_frame(false, "S6R1v4 Frame 2 Subtree Flat-DFS build+prescan matches vanilla");
    CHECK(mirror_tbl.subtree_rebuilds == 1u && mirror_tbl.max_subtree_nodes_seen == static_cast<uint32_t>(kTotal) &&
          mirror_tbl.subtree_nodes_prescan == static_cast<uint64_t>(kTotal),
          "S6R1v4 Frame 2 captured and prescanned all 12000 subtree nodes");

    run_mir_frame(false, "S6R1v4 Frame 3 Subtree HIT matches vanilla");
    CHECK(mirror_tbl.subtree_hits == 1u && mirror_tbl.subtree_rebuilds == 1u,
          "S6R1v4 Frame 3 hit Subtree cache with 0 rebuild");

    FakeGuiNode unrelated_hud{};
    std::memset(&unrelated_hud, 0, sizeof(unrelated_hud));
    mts::v314::s6_mirror_invalidate_node(mirror_tbl, &unrelated_hud, false, false);
    run_mir_frame(false, "S6R1v4 Frame 4 after unrelated HUD churn still hits Subtree");
    CHECK(mirror_tbl.subtree_hits == 2u && mirror_tbl.subtree_rebuilds == 1u,
          "S6R1v4 unrelated HUD churn caused 0 invalidations");

    for (int strike = 0; strike < 4; ++strike) {
        mts::v314::s6_mirror_invalidate_node(mirror_tbl, &nodes_mir[1], false, false);
        run_mir_frame(false, "S6R1v4 churn strike frame matches vanilla");
    }
    CHECK(mirror_tbl.subtree_downgrades == 1u && mirror_tbl.subtree_active_count.load() == 0u,
          "S6R1v4 auto-downgraded churning container to 1-level Direct-Sibling Mirror");
    CHECK(mirror_tbl.rebuilds == 1u, "S6R1v4 captured 1-level direct siblings inline");

    mts::v314::s6_mirror_invalidate_node(mirror_tbl, &nodes_mir[1], false, false);
    run_mir_frame(false, "S6R1v4 downgraded 1-level HIT ignores grandchild churn");
    CHECK(mirror_tbl.hits == 1u && mirror_tbl.nodes_prescanned == static_cast<uint64_t>(kRoots),
          "S6R1v4 downgraded 1-level Mirror hit cleanly with 8-slice pre-scan");

    g_reentrant_tbl    = &mirror_tbl;
    g_reentrant_parent = &container_parent;
    g_reentrant_hits   = 0u;
    run_mir_frame(true, "S6R1v4 1-level re-entrant mutation bailout matches vanilla");
    CHECK(mirror_tbl.reentrant_bails == 1u, "S6R1v4 detected mid-loop re-entrant mutation and bailed cleanly");
    g_reentrant_tbl    = nullptr;
    g_reentrant_parent = nullptr;
    vt_std[0x90 / 8]   = reinterpret_cast<uintptr_t>(&gui_hit_test);

    mts::v314::s6_mirror_invalidate_parent(mirror_tbl, &container_parent, true);
    CHECK(mirror_tbl.active_count.load() == 0u, "S6R1v4 parent destruction cleared active mirror slot");
}

// ============================================================================
// Test 3: S6R3 CGui::HandleInput fast element loop parity
// ============================================================================

struct alignas(8) FakeGuiElem {
    uintptr_t* vtable;
    uint8_t    disabled;    // +0x08
    uint8_t    enabled;     // +0x09
    uint8_t    pad0a;
    uint8_t    want_focus;  // +0x0b
    uint8_t    pad0c[4];
    uint8_t    cur_state;   // +0x10
    uint8_t    prev_state;  // +0x11
    uint8_t    pad12[6];
    uint32_t   update_hits;
};
static_assert(offsetof(FakeGuiElem, disabled)   == 0x08);
static_assert(offsetof(FakeGuiElem, enabled)    == 0x09);
static_assert(offsetof(FakeGuiElem, want_focus) == 0x0b);
static_assert(offsetof(FakeGuiElem, cur_state)  == 0x10);
static_assert(offsetof(FakeGuiElem, prev_state) == 0x11);

void    __fastcall elem_noop_v38(void*, void*) {}
void    __fastcall elem_active_v38(void* p, void*) { ++static_cast<FakeGuiElem*>(p)->update_hits; }
uint8_t __fastcall elem_false_vd0(void*) { return 0u; }
uint8_t __fastcall elem_true_vd0(void*)  { return 1u; }

void test_s6r3_gui_update_elements() {
    uintptr_t vt_noop_nofocus[0xe0 / 8] = {};
    vt_noop_nofocus[0x38 / 8] = reinterpret_cast<uintptr_t>(&elem_noop_v38);
    vt_noop_nofocus[0xd0 / 8] = reinterpret_cast<uintptr_t>(&elem_false_vd0);

    uintptr_t vt_active_nofocus[0xe0 / 8] = {};
    vt_active_nofocus[0x38 / 8] = reinterpret_cast<uintptr_t>(&elem_active_v38);
    vt_active_nofocus[0xd0 / 8] = reinterpret_cast<uintptr_t>(&elem_false_vd0);

    uintptr_t vt_active_focus[0xe0 / 8] = {};
    vt_active_focus[0x38 / 8] = reinterpret_cast<uintptr_t>(&elem_active_v38);
    vt_active_focus[0xd0 / 8] = reinterpret_cast<uintptr_t>(&elem_true_vd0);

    constexpr int32_t kN = 10000;
    std::vector<FakeGuiElem> elems(kN);
    std::vector<uint8_t*>    ptrs(kN);
    for (int32_t i = 0; i < kN; ++i) {
        auto& e = elems[i];
        std::memset(&e, 0, sizeof(e));
        e.disabled   = (i % 11 == 0) ? 1u : 0u;
        e.enabled    = (i % 3 != 0) ? 1u : 0u;
        e.cur_state  = static_cast<uint8_t>((i & 1) ? 1u : 0u);
        e.prev_state = 99u;
        e.want_focus = (i == 7777 || i == 9123) ? 1u : 0u;
        if (i % 20 == 0 || i == 7777 || i == 9123) e.vtable = vt_active_focus;
        else if (i % 2 == 0)                       e.vtable = vt_noop_nofocus;
        else                                       e.vtable = vt_active_nofocus;
        ptrs[i] = reinterpret_cast<uint8_t*>(&e);
    }
    elems[7777].disabled = 0; elems[7777].enabled = 1;
    elems[9123].disabled = 0; elems[9123].enabled = 1;

    uint64_t scanned = 0, dev38 = 0, devd0 = 0;
    void* focus = mts::v314::s6_gui_update_elements_core(
        ptrs.data(), kN, nullptr,
        reinterpret_cast<uintptr_t>(&elem_noop_v38),
        reinterpret_cast<uintptr_t>(&elem_false_vd0),
        &scanned, &dev38, &devd0);

    CHECK(scanned == static_cast<uint64_t>(kN), "S6R3 scanned all 10000 elements");
    CHECK(dev38 > 2500u, "S6R3 devirtualized noop vfn[+0x38]");
    CHECK(devd0 > 5000u, "S6R3 devirtualized false vfn[+0xd0]");
    CHECK(focus == &elems[9123], "S6R3 selected focus-requesting element 9123");
    CHECK(elems[7777].want_focus == 0u && elems[9123].want_focus == 0u, "S6R3 cleared want_focus");
    CHECK(elems[9123].update_hits == 1u, "S6R3 invoked active vfn[+0x38]");
    CHECK(elems[9123].prev_state == 1u && elems[9123].cur_state == 0u, "S6R3 shifted cur_state -> prev_state");
    CHECK(elems[0].prev_state == 99u, "S6R3 skipped disabled/hidden element 0");

    std::vector<FakeGuiElem> elems2(kN);
    std::vector<uint8_t*>    ptrs2(kN);
    for (int32_t i = 0; i < kN; ++i) {
        auto& e = elems2[i];
        std::memset(&e, 0, sizeof(e));
        e.disabled   = (i % 11 == 0) ? 1u : 0u;
        e.enabled    = (i % 3 != 0) ? 1u : 0u;
        e.cur_state  = static_cast<uint8_t>((i & 1) ? 1u : 0u);
        e.prev_state = 99u;
        e.want_focus = (i == 7777 || i == 9123) ? 1u : 0u;
        if (i % 20 == 0 || i == 7777 || i == 9123) e.vtable = vt_active_focus;
        else if (i % 2 == 0)                       e.vtable = vt_noop_nofocus;
        else                                       e.vtable = vt_active_nofocus;
        ptrs2[i] = reinterpret_cast<uint8_t*>(&e);
    }
    elems2[7777].disabled = 0; elems2[7777].enabled = 1;
    elems2[9123].disabled = 0; elems2[9123].enabled = 1;

    std::vector<int32_t> buckets[8];
    for (int w = 0; w < 8; ++w) {
        int32_t b = (kN * w) / 8;
        int32_t e = (kN * (w + 1)) / 8;
        for (int32_t i = b; i < e; ++i) {
            if (ptrs2[i][8] == 0u && ptrs2[i][9] != 0u) buckets[w].push_back(i);
        }
    }
    uint64_t sc2 = 0, d38_2 = 0, dd0_2 = 0;
    void* focus2 = mts::v314::s6_gui_update_elements_filtered_core(
        ptrs2.data(), kN, buckets, 8u, nullptr,
        reinterpret_cast<uintptr_t>(&elem_noop_v38),
        reinterpret_cast<uintptr_t>(&elem_false_vd0),
        &sc2, &d38_2, &dd0_2);
    CHECK(focus2 == &elems2[9123], "S6R3b filtered focus matches serial");
    CHECK(sc2 == scanned && d38_2 == dev38 && dd0_2 == devd0, "S6R3b filtered counts match serial");
    bool e_eq = true;
    for (int32_t i = 0; i < kN; ++i) {
        if (elems[i].prev_state != elems2[i].prev_state ||
            elems[i].cur_state  != elems2[i].cur_state ||
            elems[i].want_focus != elems2[i].want_focus ||
            elems[i].update_hits != elems2[i].update_hits) {
            e_eq = false;
            break;
        }
    }
    CHECK(e_eq, "S6R3b filtered element mutations match serial bit-for-bit");
}

// ============================================================================
// Test 4: S6R4 Cached GetDoubleClickTime TTL evaluation
// ============================================================================

uint32_t g_mock_dblclick_val   = 500u;
uint32_t g_mock_dblclick_calls = 0u;
uint32_t mock_query_dblclick() {
    ++g_mock_dblclick_calls;
    return g_mock_dblclick_val;
}

void test_s6r4_dblclick_cache() {
    mts::v314::S6DoubleClickCache cache{};
    g_mock_dblclick_val   = 500u;
    g_mock_dblclick_calls = 0u;

    CHECK(mts::v314::s6_cached_dblclick_eval(1000u, 5000u, cache, &mock_query_dblclick) == 500u,
          "S6R4 initial query returns 500");
    CHECK(g_mock_dblclick_calls == 1u, "S6R4 initial query called OS once");

    g_mock_dblclick_val = 350u;
    CHECK(mts::v314::s6_cached_dblclick_eval(5999u, 5000u, cache, &mock_query_dblclick) == 500u,
          "S6R4 cache hit within 5000ms TTL");
    CHECK(g_mock_dblclick_calls == 1u, "S6R4 zero OS calls during TTL");

    CHECK(mts::v314::s6_cached_dblclick_eval(6000u, 5000u, cache, &mock_query_dblclick) == 350u,
          "S6R4 refreshes cleanly at TTL expiry");
    CHECK(g_mock_dblclick_calls == 2u, "S6R4 refreshed OS value once after TTL");
}

// ============================================================================
// Test 5: S6R5 Smart Galaxy-Map Pacing + S6R5b D3D11/Gfx Drain Floor
// ============================================================================

void test_s6r5_pace_state_machine() {
    mts::v314::S6PaceState st{};
    st.grace_qpc = 250;

    mts::v314::S6PaceInput in{};
    in.window_active    = true;
    in.has_idler        = true;
    in.exiting          = false;
    in.viewed_system_id = -1;
    in.game_paused      = 0u;
    in.game_speed       = 4;
    in.cam_vp[0]        = 1.0f;
    in.cam_pos[2]       = 500.0f;

    in.now_qpc = 1000;
    auto d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(!d.is_minimized && d.force_immediate && !d.should_pace_ff, "S6R5 initial frame runs native FPS");

    in.now_qpc = 1200;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(!d.should_pace_ff, "S6R5 stays native FPS during grace window");

    in.now_qpc = 1300;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(!d.is_minimized && d.should_pace_ff, "S6R5 paces stationary Galaxy View on Fastest");

    in.now_qpc = 1400;
    in.viewed_system_id = 42;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(d.force_immediate && !d.should_pace_ff, "S6R5 switching into solar system restores native FPS");

    in.now_qpc = 2000;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(!d.should_pace_ff, "S6R5 NEVER paces solar system view");

    in.now_qpc = 2100;
    in.viewed_system_id = -1;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(d.force_immediate && !d.should_pace_ff, "S6R5 returning to galaxy view grants native grace");

    in.now_qpc = 2400;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(d.should_pace_ff, "S6R5 resumes galaxy pacing after grace");

    in.now_qpc = 2500;
    in.game_paused = 1u;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(!d.should_pace_ff, "S6R5 NEVER paces when paused");

    in.game_paused = 0u;
    in.game_speed  = 2;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(!d.should_pace_ff, "S6R5 NEVER paces on Normal speed");

    in.game_speed = 3;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(d.should_pace_ff, "S6R5 paces stationary Galaxy View on Fast speed");

    in.now_qpc = 2600;
    in.cam_vp[12] = 12.5f;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(d.force_immediate && !d.should_pace_ff, "S6R5 camera VP movement restores native FPS");

    in.now_qpc = 2900;
    in.user_input_active = true;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(d.force_immediate && !d.should_pace_ff, "S6R5 user input restores native FPS");

    in.user_input_active = false;
    in.now_qpc = 3300;
    in.window_active = false;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(d.is_minimized, "S6R5 detects minimized window");

    in.now_qpc = 3400;
    in.window_active = true;
    d = mts::v314::s6_eval_pace_state(in, st);
    CHECK(!d.is_minimized && d.force_immediate && !d.should_pace_ff, "S6R5 restores native FPS on alt-tab restore");

    // S6R5b periodic D3D11/Gfx drain floor (4 Hz minimized / 2 Hz fast_hz==0)
    mts::v314::S6PaceDecision min_dec{};
    min_dec.is_minimized = true;
    bool is_min_skip = false;
    CHECK(!mts::v314::s6_should_skip_outer_render(min_dec, 1000, 0, -1, 0, 250, 500, &is_min_skip) && !is_min_skip,
          "S6R5b allows initial minimized drain frame");
    CHECK(mts::v314::s6_should_skip_outer_render(min_dec, 1100, 1000, -1, 0, 250, 500, &is_min_skip) && is_min_skip,
          "S6R5b skips redundant minimized renders within 250ms drain window");
    CHECK(!mts::v314::s6_should_skip_outer_render(min_dec, 1250, 1000, -1, 0, 250, 500, &is_min_skip) && !is_min_skip,
          "S6R5b forces periodic minimized drain frame at >=250ms (4 Hz)");

    mts::v314::S6PaceDecision ff_dec{};
    ff_dec.should_pace_ff = true;
    CHECK(mts::v314::s6_should_skip_outer_render(ff_dec, 1300, 1000, 0, 0, 250, 500, &is_min_skip) && !is_min_skip,
          "S6R5b skips fast_hz==0 frames within 500ms drain window");
    CHECK(!mts::v314::s6_should_skip_outer_render(ff_dec, 1500, 1000, 0, 0, 250, 500, &is_min_skip),
          "S6R5b forces periodic drain frame at >=500ms (2 Hz) when fast_hz==0");
    CHECK(mts::v314::s6_should_skip_outer_render(ff_dec, 1080, 1000, 30, 100, 250, 500, &is_min_skip),
          "S6R5b honors pacing interval (<interval skips)");
    CHECK(!mts::v314::s6_should_skip_outer_render(ff_dec, 1100, 1000, 30, 100, 250, 500, &is_min_skip),
          "S6R5b honors pacing interval (>=interval renders)");
    CHECK(!mts::v314::s6_should_skip_outer_render(ff_dec, 1001, 1000, -1, 0, 250, 500, &is_min_skip),
          "S6R5b never skips visible frames when fast_hz==-1");
}

// ============================================================================
// Test 6: S6R6 Compaction, S6R7 Smooth-Interact, and Board #137 Bugfix Audit
// ============================================================================

void test_s6r6_and_s6r7() {
    struct Obj { uintptr_t vt; int id; };
    constexpr uintptr_t kGalVt   = 0x141f8c700ULL;
    constexpr uintptr_t kFleetVt = 0x141f8d000ULL;
    std::vector<Obj> objs(5000);
    std::vector<void*> arr(5000), expected;
    for (int i = 0; i < 5000; ++i) {
        objs[i].vt = (i % 5 == 0) ? kFleetVt : kGalVt;
        objs[i].id = i;
        arr[i] = &objs[i];
        if (objs[i].vt != kGalVt) expected.push_back(&objs[i]);
    }
    int32_t new_n = mts::v314::s6_compact_ptrs_by_vtable(arr.data(), 5000, kGalVt);
    CHECK(new_n == static_cast<int32_t>(expected.size()) && new_n == 1000,
          "S6R6 compact_by_vtable removed all 4000 gal icons in O(N)");
    arr.resize(static_cast<size_t>(new_n));
    CHECK(arr == expected, "S6R6 compact_by_vtable preserved exact icon order");

    std::vector<const void*> drops;
    std::vector<void*> arr2 = expected, expected2;
    for (size_t i = 0; i < arr2.size(); ++i) {
        if (i % 7 == 0) drops.push_back(arr2[i]);
        else expected2.push_back(arr2[i]);
    }
    std::sort(drops.begin(), drops.end());
    int32_t new_n2 = mts::v314::s6_compact_ptrs_by_sorted_set(
        arr2.data(), static_cast<int32_t>(arr2.size()), drops.data(), drops.size());
    CHECK(new_n2 == static_cast<int32_t>(expected2.size()), "S6R6 compact_by_sorted_set exact count");
    arr2.resize(static_cast<size_t>(new_n2));
    CHECK(arr2 == expected2, "S6R6 compact_by_sorted_set preserved order");

    mts::v314::S6SmoothTickInput st{};
    st.now_qpc             = 1000;
    st.smooth_until_qpc    = 1400;
    st.last_tick_qpc       = 990;
    st.min_tick_interval   = 16;
    st.rendered_since_tick = 1;
    st.is_single_player    = true;
    st.window_active       = true;
    st.game_paused         = 0;
    st.game_speed          = 4;
    st.in_midtick          = 0;

    CHECK(mts::v314::s6_should_defer_tick_for_smooth_interact(st),
          "S6R7 defers tick when <16ms elapsed during smooth burst");
    st.last_tick_qpc = 980; // 20ms >= 16ms, rendered_since_tick=1 -> allow
    CHECK(!mts::v314::s6_should_defer_tick_for_smooth_interact(st),
          "S6R7 allows tick once >=1 frame rendered and >=16ms elapsed");
    st.rendered_since_tick = 0;
    CHECK(mts::v314::s6_should_defer_tick_for_smooth_interact(st),
          "S6R7 guarantees >=1 rendered frame between ticks");
    st.is_single_player = false;
    CHECK(!mts::v314::s6_should_defer_tick_for_smooth_interact(st),
          "S6R7 auto-bypasses in multiplayer");
    st.is_single_player = true;
    st.game_speed = 2;
    CHECK(!mts::v314::s6_should_defer_tick_for_smooth_interact(st),
          "S6R7 auto-bypasses at Slow/Normal speed");
    st.game_speed = 4;
    st.now_qpc = 1500;
    CHECK(!mts::v314::s6_should_defer_tick_for_smooth_interact(st),
          "S6R7 zero deferral after smooth window expires");

    // Board #137 S6R7 fix regression tests:
    CHECK(mts::v314::kS6DefaultSmoothTickMs == 16,
          "Board #137: kS6DefaultSmoothTickMs defaults to 16ms (~60 Hz)");

    bool is_sys = false;
    // Plain user_input_active (no sys_diff, no cam_diff) MUST NOT trigger smooth burst
    CHECK(!mts::v314::s6_should_trigger_smooth_burst(false, false, true, &is_sys),
          "Board #137: plain mouse/input without cam_diff/sys_diff does NOT trigger S6R7 burst");
    // Unfocused camera diff MUST NOT trigger smooth burst
    CHECK(!mts::v314::s6_should_trigger_smooth_burst(false, true, false, &is_sys),
          "Board #137: unfocused cam_diff does NOT trigger S6R7 burst");
    // Focused camera diff MUST trigger non-sys smooth burst
    CHECK(mts::v314::s6_should_trigger_smooth_burst(false, true, true, &is_sys) && !is_sys,
          "Board #137: focused cam_diff triggers cam S6R7 burst");
    // System switch MUST trigger sys smooth burst even without focus check
    CHECK(mts::v314::s6_should_trigger_smooth_burst(true, false, false, &is_sys) && is_sys,
          "Board #137: sys_diff triggers extended sys S6R7 burst");
}

// ============================================================================
// Test 6B: S6R7 Cumulative Frame-Budget Pacing, Lerp-Tail Kill & Lock-On Filter
// ============================================================================

void test_s6r7_cumulative_budget_and_camera_filters() {
    SetEnvironmentVariableW(L"MTS_RENDER_SMOOTH_TICK_MS", nullptr);
    SetEnvironmentVariableW(L"MTS_SMOOTH_INTERACT_TICK_MS", nullptr);
    SetEnvironmentVariableW(L"MTS_RENDER_SMOOTH_MS", nullptr);
    SetEnvironmentVariableW(L"MTS_SMOOTH_INTERACT_MS", nullptr);
    {
        int32_t b_ms = 0, h_ms = 0;
        mts::v314::s6_resolve_smooth_config(&b_ms, &h_ms);
        CHECK(b_ms == 10 && h_ms == 150,
              "S6R7 default config resolves to 10ms sim budget and 150ms hold");

        SetEnvironmentVariableW(L"MTS_SMOOTH_INTERACT_TICK_MS", L"14");
        mts::v314::s6_resolve_smooth_config(&b_ms, &h_ms);
        CHECK(b_ms == 14, "S6R7 falls back to MTS_SMOOTH_INTERACT_TICK_MS when primary unset");

        SetEnvironmentVariableW(L"MTS_RENDER_SMOOTH_TICK_MS", L"8");
        SetEnvironmentVariableW(L"MTS_SMOOTH_INTERACT_MS", L"200");
        mts::v314::s6_resolve_smooth_config(&b_ms, &h_ms);
        CHECK(b_ms == 8 && h_ms == 200,
              "S6R7 MTS_RENDER_SMOOTH_TICK_MS takes priority over MTS_SMOOTH_INTERACT_TICK_MS");

        SetEnvironmentVariableW(L"MTS_RENDER_SMOOTH_TICK_MS", L"50");
        mts::v314::s6_resolve_smooth_config(&b_ms, &h_ms);
        CHECK(b_ms == 16, "S6R7 clamps legacy 50ms budget safely to [1, 16]ms");

        SetEnvironmentVariableW(L"MTS_RENDER_SMOOTH_TICK_MS", nullptr);
        SetEnvironmentVariableW(L"MTS_SMOOTH_INTERACT_TICK_MS", nullptr);
        SetEnvironmentVariableW(L"MTS_RENDER_SMOOTH_MS", nullptr);
        SetEnvironmentVariableW(L"MTS_SMOOTH_INTERACT_MS", nullptr);
    }

    constexpr int64_t kFramePeriodUs = 16667; // 16.67 ms (60 Hz)
    constexpr int64_t kBudgetUs      = 10000; // 10.00 ms cumulative sim budget
    constexpr int64_t kSampleUs      = 14000; // 14.00 ms camera sample period

    // (a) Fast 0.8 ms ticks run ~12 ticks per 16.67 ms window (>=10x over old 1-tick/frame gate!)
    {
        bool     win_active = false;
        int64_t  win_start  = 0;
        int64_t  sim_used   = 0;
        uint32_t ticks_win  = 0u;
        int64_t  est_sub    = 0;
        int64_t  last_day   = 0;
        uint32_t rendered   = 1u;
        int64_t  now        = 0;

        uint32_t ticks_w1    = 0u;
        uint32_t deferred_w1 = 0u;
        while (now < kFramePeriodUs) {
            const bool defer = mts::v314::s6_smooth_budget_should_defer(
                now, 100000, kFramePeriodUs, kBudgetUs,
                true, true, 0u, 4, 0u, false,
                &win_active, &win_start, &sim_used, &ticks_win,
                rendered, est_sub, last_day);
            if (!defer) {
                const int64_t t_start = now;
                now += 800;
                mts::v314::s6_smooth_budget_record_tick(
                    t_start, 800, false,
                    &win_active, &win_start, &sim_used, &ticks_win, &est_sub, &last_day);
                rendered = 0u;
                ++ticks_w1;
            } else {
                ++deferred_w1;
            }
            now += 250;
            ++rendered;
        }
        CHECK(ticks_w1 == 12u, "S6R7 (a): 0.8ms ticks execute 12 ticks in first 16.67ms window (>=10x vs 1)");
        CHECK(sim_used <= kBudgetUs && deferred_w1 > 0u,
              "S6R7 (a): remaining frame headroom yields smooth pure-render frames");

        win_active = false; win_start = 0; sim_used = 0; ticks_win = 0u; est_sub = 0; last_day = 0;
        uint32_t vsync_ticks = 0u;
        uint32_t vsync_skips = 0u;
        for (int f = 0; f < 10; ++f) {
            const int64_t f_start = static_cast<int64_t>(f) * 16250;
            const bool defer = mts::v314::s6_smooth_budget_should_defer(
                f_start, 300000, kFramePeriodUs, kBudgetUs,
                true, true, 0u, 4, 0u, false,
                &win_active, &win_start, &sim_used, &ticks_win,
                1u, est_sub, last_day);
            if (!defer) {
                mts::v314::s6_smooth_budget_record_tick(
                    f_start, 840, false,
                    &win_active, &win_start, &sim_used, &ticks_win, &est_sub, &last_day);
                ++vsync_ticks;
            } else {
                ++vsync_skips;
            }
        }
        CHECK(vsync_ticks == 10u && vsync_skips == 0u,
              "S6R7 (a): zero 60Hz VSync resonance skips on 0.84ms ticks");
    }

    // (b) Heavy 25 ms late-game ticks still advance 1 tick per frame without extra 16ms dead-wait
    {
        bool     win_active = false;
        int64_t  win_start  = 0;
        int64_t  sim_used   = 0;
        uint32_t ticks_win  = 0u;
        int64_t  est_sub    = 0;
        int64_t  last_day   = 0;
        int64_t  now        = 0;
        uint32_t heavy_ticks  = 0u;
        uint32_t heavy_defers = 0u;
        for (int f = 0; f < 10; ++f) {
            const bool defer = mts::v314::s6_smooth_budget_should_defer(
                now, 500000, kFramePeriodUs, kBudgetUs,
                true, true, 0u, 4, 0u, false,
                &win_active, &win_start, &sim_used, &ticks_win,
                1u, est_sub, last_day);
            if (!defer) {
                const int64_t t_start = now;
                now += 25000;
                mts::v314::s6_smooth_budget_record_tick(
                    t_start, 25000, false,
                    &win_active, &win_start, &sim_used, &ticks_win, &est_sub, &last_day);
                ++heavy_ticks;
            } else {
                ++heavy_defers;
            }
            now += 1000;
        }
        CHECK(heavy_ticks == 10u && heavy_defers == 0u,
              "S6R7 (b): heavy 25ms late-game ticks advance 1 tick/frame with zero extra 16ms dead-wait");
    }

    // (c1) Asymptotic sub-pixel camera lerp tail stops arming S6R7 quickly
    {
        bool    cam_init     = false;
        int32_t last_sys     = -2;
        float   last_vp[16]  = {};
        float   last_pos[3]  = {};
        int64_t last_samp    = 0;

        float vp[16]  = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,500.0f,1 };
        float pos[3]  = { 0.0f, 0.0f, 500.0f };
        const float target_z = 450.0f;
        const float alpha    = (1.0f / 60.0f) / 0.15f;

        bool is_sys = false, moved = false, lock_sup = false;
        CHECK(!mts::v314::s6_eval_smooth_cam_trigger(
                  0, kSampleUs, -1, vp, pos, true, false, false,
                  &cam_init, &last_sys, last_vp, last_pos, &last_samp,
                  &is_sys, &moved, &lock_sup),
              "S6R7 (c1): initial camera snapshot does not trigger burst");

        uint32_t early_triggers = 0u;
        uint32_t tail_triggers  = 0u;
        int64_t  smooth_until   = 0;
        for (int f = 1; f <= 120; ++f) {
            const int64_t t = static_cast<int64_t>(f) * kFramePeriodUs;
            pos[2] = (1.0f - alpha) * pos[2] + alpha * target_z;
            vp[14] = pos[2];
            const bool trig = mts::v314::s6_eval_smooth_cam_trigger(
                t, kSampleUs, -1, vp, pos, true, false, false,
                &cam_init, &last_sys, last_vp, last_pos, &last_samp,
                &is_sys, &moved, &lock_sup);
            if (trig) {
                if (t < 550000) ++early_triggers;
                else            ++tail_triggers;
                smooth_until = t + 150000;
            }
        }
        CHECK(early_triggers >= 15u && tail_triggers == 0u,
              "S6R7 (c1): perceptible threshold stops re-arming during 550ms..2000ms exponential lerp tail");
        CHECK(smooth_until <= 700000,
              "S6R7 (c1): 150ms hold expires by <=700ms after scroll notch (was ~1830ms)");
    }

    // (c2) Passive entity lock-on / fleet-follow drift does NOT arm S6R7 without user camera input
    {
        bool    cam_init     = false;
        int32_t last_sys     = -2;
        float   last_vp[16]  = {};
        float   last_pos[3]  = {};
        int64_t last_samp    = 0;
        float   vp[16]       = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,200.0f,1 };
        float   pos[3]       = { 0.0f, 0.0f, 200.0f };
        bool is_sys = false, moved = false, lock_sup = false;

        (void)mts::v314::s6_eval_smooth_cam_trigger(
            0, kSampleUs, -1, vp, pos, true, true, false,
            &cam_init, &last_sys, last_vp, last_pos, &last_samp,
            &is_sys, &moved, &lock_sup);

        uint32_t passive_triggers   = 0u;
        uint32_t passive_suppressed = 0u;
        for (int f = 1; f <= 100; ++f) {
            const int64_t t = static_cast<int64_t>(f) * kFramePeriodUs;
            pos[0] += 2.5f;
            vp[12] -= 2.5f;
            if (mts::v314::s6_eval_smooth_cam_trigger(
                    t, kSampleUs, -1, vp, pos, true, true, false,
                    &cam_init, &last_sys, last_vp, last_pos, &last_samp,
                    &is_sys, &moved, &lock_sup)) {
                ++passive_triggers;
            }
            if (lock_sup) ++passive_suppressed;
        }
        CHECK(passive_triggers == 0u && passive_suppressed == 100u,
              "S6R7 (c2): passive fleet-follow lock-on drift causes 0 S6R7 triggers across 100 frames");

        pos[2] -= 10.0f;
        vp[14] -= 10.0f;
        const bool active_locked_trig = mts::v314::s6_eval_smooth_cam_trigger(
            101 * kFramePeriodUs, kSampleUs, -1, vp, pos, true, true, true,
            &cam_init, &last_sys, last_vp, last_pos, &last_samp,
            &is_sys, &moved, &lock_sup);
        CHECK(active_locked_trig && !lock_sup,
              "S6R7 (c2): active wheel/orbit input during fleet lock-on still enables 60 FPS smooth zoom");
    }

    // (d) Active user drag/zoom caps sim work to <=10 ms/frame (~60 FPS) + Day-tick 0 safety
    {
        bool     win_active = false;
        int64_t  win_start  = 0;
        int64_t  sim_used   = 0;
        uint32_t ticks_win  = 0u;
        int64_t  est_sub    = 0;
        int64_t  last_day   = 0;
        uint32_t rendered   = 1u;

        int64_t  now = 0;
        uint32_t total_ticks   = 0u;
        uint32_t total_renders = 0u;
        for (int w = 0; w < 5; ++w) {
            const int64_t w_end = static_cast<int64_t>(w + 1) * kFramePeriodUs;
            uint32_t ticks_this_win = 0u;
            while (now < w_end) {
                const bool defer = mts::v314::s6_smooth_budget_should_defer(
                    now, 500000, kFramePeriodUs, kBudgetUs,
                    true, true, 0u, 4, 0u, false,
                    &win_active, &win_start, &sim_used, &ticks_win,
                    rendered, est_sub, last_day);
                if (!defer) {
                    const int64_t ts = now;
                    now += 4000;
                    mts::v314::s6_smooth_budget_record_tick(
                        ts, 4000, false,
                        &win_active, &win_start, &sim_used, &ticks_win, &est_sub, &last_day);
                    rendered = 0u;
                    ++ticks_this_win;
                    ++total_ticks;
                }
                now += 500;
                ++rendered;
                ++total_renders;
            }
            CHECK(ticks_this_win == 2u && sim_used <= kBudgetUs,
                  "S6R7 (d): active drag caps 4ms ticks to <=8ms/frame (<=10ms budget) leaving >=60 FPS render headroom");
        }
        CHECK(total_ticks == 10u && total_renders >= 50u,
              "S6R7 (d): continuous drag delivers smooth high-FPS camera frames while capping sim budget");

        win_active = false; win_start = 0; sim_used = 0; ticks_win = 0u; est_sub = 800; last_day = 30000;
        mts::v314::s6_smooth_budget_record_tick(0, 7200, false, &win_active, &win_start, &sim_used, &ticks_win, &est_sub, &last_day);
        CHECK(mts::v314::s6_smooth_budget_should_defer(
                  8000, 500000, kFramePeriodUs, kBudgetUs,
                  true, true, 0u, 4, 0u, true,
                  &win_active, &win_start, &sim_used, &ticks_win,
                  1u, est_sub, last_day),
              "S6R7 (d): heavy Day-tick 0 defers cleanly when sub-ticks already consumed frame budget");
        CHECK(!mts::v314::s6_smooth_budget_should_defer(
                  kFramePeriodUs, 500000, kFramePeriodUs, kBudgetUs,
                  true, true, 0u, 4, 0u, true,
                  &win_active, &win_start, &sim_used, &ticks_win,
                  1u, est_sub, last_day),
              "S6R7 (d): Day-tick 0 runs immediately at start of next frame window (never starves)");
    }
}

// ============================================================================
// Test 7: Safe Default-Disabled Runtime Lifecycle + JSON Output Check
// ============================================================================

void test_disabled_lifecycle() {
    SetEnvironmentVariableW(L"MTS_OPT_S6_RENDER", nullptr);
    SetEnvironmentVariableW(L"MTS_RENDER_FAST_HZ", nullptr);
    mts::MtContext ctx{};
    ctx.exe_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    ctx.exe_module = GetModuleHandleW(nullptr);
    auto r = mts::v314::init_opt_s6_render(ctx);
    CHECK(!r.enabled && !r.installed && r.hooks_ok == 0u && r.hooks_failed == 0u,
          "Default init_opt_s6_render disabled cleanly without installing hooks");
    char json[256] = {};
    size_t pos = 0;
    mts::v314::append_opt_s6_render_json(json, sizeof(json), &pos);
    CHECK(std::strstr(json, "\"enabled\": false") != nullptr, "Disabled JSON output valid");
    CHECK(mts::v314::s6_should_allow_midtick_render(), "Midtick pregate returns true when disabled");
    mts::v314::shutdown_opt_s6_render(false);
}

} // namespace

int main() {
    test_pe_static_verification();
    test_s6r2a_cull_icons();
    test_s6r1_collect_render_objects();
    test_s6r3_gui_update_elements();
    test_s6r4_dblclick_cache();
    test_s6r5_pace_state_machine();
    test_s6r6_and_s6r7();
    test_s6r7_cumulative_budget_and_camera_filters();
    test_disabled_lifecycle();

    std::printf("[test_v314_render] %d/%d checks passed, %d failed\n",
                g_checks - g_fails, g_checks, g_fails);
    return (g_fails == 0) ? 0 : 1;
}
