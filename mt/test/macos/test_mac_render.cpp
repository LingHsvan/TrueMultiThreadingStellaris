#include "mac_module.h"
#include "opt_mac_render.h"

#if !defined(MTS_MAC_STANDALONE_ENV_STUBS) && __has_include("mac_config.h") && __has_include("mac_hook.h") && __has_include("mac_topology.h")
#include "mac_config.h"
#include "mac_hook.h"
#include "mac_topology.h"
#define MTS_HAS_FULL_MAC_CORE 1
#else
#define MTS_HAS_FULL_MAC_CORE 0
#endif

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#ifdef MTS_MAC_STANDALONE_ENV_STUBS
namespace mts::mac {
bool mac_env_bool(const char* name, bool default_val) {
    if (!name || !name[0]) return default_val;
    const char* v = std::getenv(name);
    if (!v || !v[0]) return default_val;
    if (std::strcmp(v, "1") == 0 || std::strcmp(v, "true") == 0 || std::strcmp(v, "TRUE") == 0)
        return true;
    if (std::strcmp(v, "0") == 0 || std::strcmp(v, "false") == 0 || std::strcmp(v, "FALSE") == 0)
        return false;
    return default_val;
}
int mac_env_int(const char* name, int default_val) {
    if (!name || !name[0]) return default_val;
    const char* v = std::getenv(name);
    if (!v || !v[0]) return default_val;
    char* end = nullptr;
    const long r = std::strtol(v, &end, 10);
    return (end != v && *end == '\0') ? static_cast<int>(r) : default_val;
}
} // namespace mts::mac
#endif

using namespace mts::mac;

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        if (cond) {                                                             \
            ++g_pass;                                                           \
        } else {                                                                \
            ++g_fail;                                                           \
            std::fprintf(stderr, "  [FAIL] line %d: %s\n", __LINE__, (msg));    \
        }                                                                       \
    } while (0)

struct EnvGuard {
    std::string key;
    std::string old_val;
    bool had_old = false;

    explicit EnvGuard(const char* k) : key(k) {
        const char* cur = std::getenv(k);
        if (cur != nullptr) {
            had_old = true;
            old_val = cur;
        }
    }
    ~EnvGuard() {
        if (had_old) {
            setenv(key.c_str(), old_val.c_str(), 1);
        } else {
            unsetenv(key.c_str());
        }
    }
    void set(const char* val) const { setenv(key.c_str(), val, 1); }
    void unset() const { unsetenv(key.c_str()); }
};

// ============================================================================
// Synthetic Engine Layout Helpers (Bit-Exact Clang arm64 ABI Fixtures)
// ============================================================================

struct FakeCArray {
    uint64_t vtable = 0;   // +0x00
    void**   data   = nullptr; // +0x08
    int32_t  cap    = 0;   // +0x10
    int32_t  size   = 0;   // +0x14
    std::vector<void*> storage;

    FakeCArray() { reset(16); }
    void reset(int32_t c) {
        storage.assign(static_cast<size_t>(c), nullptr);
        data = storage.data();
        cap  = c;
        size = 0;
    }
    void clear() { size = 0; }
};
static_assert(offsetof(FakeCArray, data) == 0x08, "FakeCArray data offset mismatch");
static_assert(offsetof(FakeCArray, cap)  == 0x10, "FakeCArray cap offset mismatch");
static_assert(offsetof(FakeCArray, size) == 0x14, "FakeCArray size offset mismatch");

void* fake_carray_push_back(void* arr_p, int32_t idx, void** elem) {
    auto* arr = static_cast<FakeCArray*>(arr_p);
    if (arr->size >= arr->cap) {
        const int32_t new_cap = (arr->cap > 0) ? (arr->cap * 2) : 16;
        arr->storage.resize(static_cast<size_t>(new_cap), nullptr);
        arr->data = arr->storage.data();
        arr->cap  = new_cap;
    }
    if (idx < arr->size) {
        std::memmove(
            arr->data + idx + 1,
            arr->data + idx,
            static_cast<size_t>(arr->size - idx) * sizeof(void*));
    }
    arr->data[idx] = *elem;
    ++arr->size;
    return arr->data + idx;
}

// Synthetic CMapIcon matching audited arm64 offsets
struct alignas(16) FakeMapIcon {
    uintptr_t* vtable;               // +0x00
    uint8_t    pad08[0x10 - 0x08];
    uint8_t    should_cull;          // +0x10
    uint8_t    pad11[0x50 - 0x11];
    float      pos3[3];              // +0x50
    uint8_t    pad5c[0x74 - 0x5c];
    float      clustered_pos[2];     // +0x74
    uint8_t    is_clustered;         // +0x7c
    uint8_t    pad7d[0x80 - 0x7d];
    // Extra test fields outside real struct bounds
    int32_t    test_group;
    uint64_t   test_sort_key;
    MacVec4f   test_rect;
};
static_assert(offsetof(FakeMapIcon, should_cull)   == 0x10, "should_cull +0x10");
static_assert(offsetof(FakeMapIcon, pos3)          == 0x50, "pos3 +0x50");
static_assert(offsetof(FakeMapIcon, clustered_pos) == 0x74, "clustered_pos +0x74");
static_assert(offsetof(FakeMapIcon, is_clustered)  == 0x7c, "is_clustered +0x7c");

uint8_t fake_icon_should_cull_fast(void* p) {
    return static_cast<const FakeMapIcon*>(p)->should_cull;
}
int32_t fake_icon_get_group_fast(void* p) {
    return static_cast<const FakeMapIcon*>(p)->test_group;
}
int32_t fake_icon_get_group_gal(void*) {
    return 5;
}
uint64_t fake_icon_get_sort_key(void* p) {
    return static_cast<const FakeMapIcon*>(p)->test_sort_key;
}
MacVec4f fake_icon_get_rect(void* p) {
    return static_cast<const FakeMapIcon*>(p)->test_rect;
}
void fake_icon_apply_pos(void* p, const float* pos2) {
    auto* ic = static_cast<FakeMapIcon*>(p);
    ic->clustered_pos[0] = pos2[0];
    ic->clustered_pos[1] = pos2[1];
    ic->is_clustered     = 1u;
}

// Synthetic C2dObject matching audited arm64 offsets (21/21 shared vtable slots)
struct alignas(16) FakeGuiNode {
    uintptr_t* vtable;               // +0x00
    uint8_t    pad08[0x4e - 0x08];
    uint8_t    skip_hit_test;        // +0x4e
    uint8_t    pad4f[0x58 - 0x4f];
    float      pos[2];               // +0x58
    float      screen_pos[2];        // +0x60
    uint8_t    pad68[0x70 - 0x68];
    FakeGuiNode* next;               // +0x70
    FakeGuiNode* first_child;        // +0x78
    FakeGuiNode* last_child;         // +0x80
    FakeGuiNode* parent;             // +0x88
    uint64_t   hover_extra;          // +0x90
    uint8_t    pad98[0xa0 - 0x98];
    int32_t    clip_rect[4];         // +0xa0
    uint8_t    clip_mode;            // +0xb0
    uint8_t    is_visible;           // +0xb1
    uint8_t    padb2;
    uint8_t    is_clipped;           // +0xb3
    uint8_t    padb4[0xf8 - 0xb4];
    uint8_t    children_vis;         // +0xf8
    uint8_t    padf9[0x140 - 0xf9];
    uint64_t   long_text_ptr;        // +0x140
    uint8_t    pad148[0x14f - 0x148];
    int8_t     sso_text_flag;        // +0x14f
    // Test payload beyond 0x150
    uint8_t    custom_ret_render;
    uint8_t    custom_hit;
    uint32_t   pre_collect_calls;
    MacVec3f   last_b_val;
    MacVec2f   last_hit_pos;
};
static_assert(offsetof(FakeGuiNode, skip_hit_test) == 0x4e, "skip_hit_test +0x4e");
static_assert(offsetof(FakeGuiNode, pos)           == 0x58, "pos +0x58");
static_assert(offsetof(FakeGuiNode, screen_pos)    == 0x60, "screen_pos +0x60");
static_assert(offsetof(FakeGuiNode, next)          == 0x70, "next +0x70");
static_assert(offsetof(FakeGuiNode, first_child)   == 0x78, "first_child +0x78");
static_assert(offsetof(FakeGuiNode, last_child)    == 0x80, "last_child +0x80");
static_assert(offsetof(FakeGuiNode, parent)        == 0x88, "parent +0x88");
static_assert(offsetof(FakeGuiNode, hover_extra)   == 0x90, "hover_extra +0x90");
static_assert(offsetof(FakeGuiNode, clip_rect)     == 0xa0, "clip_rect +0xa0");
static_assert(offsetof(FakeGuiNode, clip_mode)     == 0xb0, "clip_mode +0xb0");
static_assert(offsetof(FakeGuiNode, is_visible)    == 0xb1, "is_visible +0xb1");
static_assert(offsetof(FakeGuiNode, is_clipped)    == 0xb3, "is_clipped +0xb3");
static_assert(offsetof(FakeGuiNode, children_vis)  == 0xf8, "children_vis +0xf8");
static_assert(offsetof(FakeGuiNode, long_text_ptr) == 0x140, "long_text_ptr +0x140");
static_assert(offsetof(FakeGuiNode, sso_text_flag) == 0x14f, "sso_text_flag +0x14f");

struct alignas(16) FakeGuiGfx {
    uint8_t pad00[0x28];
    int32_t win_w;       // +0x28
    int32_t win_h;       // +0x2c
    uint8_t pad30[0x84 - 0x30];
    float   scale_x;     // +0x84
    float   scale_y;     // +0x88
    uint8_t pad8c[0x2d0 - 0x8c];
    uint32_t vp_h;       // +0x2d0 (NOTE: verified arm64 reverse order!)
    uint32_t vp_w;       // +0x2d4
    uint8_t pad2d8[0x2e0 - 0x2d8];
    uint32_t vp_x;       // +0x2e0
    uint32_t vp_y;       // +0x2e4
    uint8_t pad2e8[0x330 - 0x2e8];
    float   mouse_x;     // +0x330
    float   mouse_y;     // +0x334
};
static_assert(offsetof(FakeGuiGfx, scale_x) == 0x84, "scale_x");
static_assert(offsetof(FakeGuiGfx, vp_h)    == 0x2d0, "vp_h");
static_assert(offsetof(FakeGuiGfx, vp_w)    == 0x2d4, "vp_w");
static_assert(offsetof(FakeGuiGfx, vp_x)    == 0x2e0, "vp_x");
static_assert(offsetof(FakeGuiNode, last_hit_pos) >= 0x150, "payload safe");

uint32_t fake_gui_pre_collect(void* n) {
    ++static_cast<FakeGuiNode*>(n)->pre_collect_calls;
    return 1u;
}
uint32_t fake_gui_ret0(void*) { return 0u; }
uint8_t  fake_gui_ret1_b(void*) { return 1u; }
uint8_t  fake_gui_is_vis_b1(void* n) { return static_cast<const FakeGuiNode*>(n)->is_visible; }
uint8_t  fake_gui_cvis_f8(void* n) { return static_cast<const FakeGuiNode*>(n)->children_vis; }
uint8_t  fake_gui_should_render_flag14f(void* n) {
    auto* g = static_cast<const FakeGuiNode*>(n);
    if (g->sso_text_flag < 0) return g->long_text_ptr != 0u ? 1u : 0u;
    return g->sso_text_flag != 0 ? 1u : 0u;
}
uint8_t  fake_gui_custom_render(void* n) {
    return static_cast<const FakeGuiNode*>(n)->custom_ret_render;
}
float fake_gui_hit_test(
    void* n, MacVec2f pos, const void* ha, const void* hb, uint8_t flag, MacVec3f bval)
{
    auto* g = static_cast<FakeGuiNode*>(n);
    (void)ha;
    (void)hb;
    (void)flag;
    g->last_hit_pos = pos;
    g->last_b_val   = bval;
    return g->custom_hit ? 1.0f : 0.0f;
}

void fake_link_child(FakeGuiNode* parent, FakeGuiNode* child) {
    child->parent = parent;
    child->next   = nullptr;
    if (!parent->first_child) {
        parent->first_child = child;
        parent->last_child  = child;
    } else {
        parent->last_child->next = child;
        parent->last_child       = child;
    }
}

// ============================================================================
// Tests
// ============================================================================

void test_cntvct_timer() {
    std::printf("[1/8] Testing CNTVCT_EL0 / CNTFRQ_EL0 Apple Silicon hardware timer...\n");
    const uint64_t frq = mac_cntfrq_hz();
    CHECK(frq == 24000000ULL || frq > 0ULL, "mac_cntfrq_hz() > 0");
    std::printf("  cntfrq_el0 = %llu Hz\n", static_cast<unsigned long long>(frq));

    const uint64_t t0 = mac_cntvct_now();
    usleep(12000); // 12 ms
    const uint64_t t1 = mac_cntvct_now();
    CHECK(t1 > t0, "CNTVCT_EL0 advances monotonically");

    const uint64_t delta_ticks = t1 - t0;
    const uint64_t expected_min = (frq * 8ULL) / 1000ULL;  // >= 8 ms
    const uint64_t expected_max = (frq * 250ULL) / 1000ULL; // <= 250 ms
    CHECK(delta_ticks >= expected_min && delta_ticks <= expected_max,
          "CNTVCT_EL0 12 ms sleep delta matches CNTFRQ_EL0 wall clock");
}

void test_pacing_state_machine() {
    std::printf("[2/8] Testing S6R5 OpenGL-on-Metal pacing state machine (4Hz/2Hz drains & 500ms wake)...\n");
    const int64_t frq = 24000000LL;
    const int64_t min_drain_ticks = frq / 4LL;   // 250 ms = 6,000,000 ticks (4 Hz)
    const int64_t ff_drain_ticks  = frq / 2LL;   // 500 ms = 12,000,000 ticks (2 Hz)
    const int64_t grace_ticks     = frq / 2LL;   // 500 ms = 12,000,000 ticks
    const int64_t pace_30hz_ticks = frq / 30LL;  // 800,000 ticks (33.33 ms)

    MacPaceState st{};
    st.grace_ticks = grace_ticks;

    MacPaceInput in{};
    in.now_ticks        = frq * 10LL;
    in.window_active    = false; // minimized
    in.has_idler        = true;
    in.viewed_system_id = -1;
    in.game_paused      = 0;
    in.game_speed       = 4;
    in.cam_vp[0]        = 1.0f;

    // 1. Minimized 4 Hz drain floor even when fast_hz == -1
    MacPaceDecision dec = mac_eval_pace_state(in, st);
    CHECK(dec.is_minimized, "minimized flag set when !window_active");
    bool is_min = false;
    CHECK(!mac_should_skip_outer_render(dec, in.now_ticks, 0, -1, 0, min_drain_ticks, ff_drain_ticks, &is_min),
          "first minimized render executes immediately");
    int64_t last_render = in.now_ticks;

    CHECK(mac_should_skip_outer_render(
              dec, in.now_ticks + (min_drain_ticks - 1), last_render, -1, 0,
              min_drain_ticks, ff_drain_ticks, &is_min) && is_min,
          "minimized outer render skips before 250ms (4Hz floor)");
    CHECK(!mac_should_skip_outer_render(
              dec, in.now_ticks + min_drain_ticks, last_render, -1, 0,
              min_drain_ticks, ff_drain_ticks, &is_min) && !is_min,
          "minimized outer render drains exactly at 250ms (4Hz floor)");

    // 2. Restore from minimized -> immediate native FPS + 500ms grace
    in.now_ticks += min_drain_ticks + 1000;
    in.window_active = true;
    dec = mac_eval_pace_state(in, st);
    CHECK(!dec.is_minimized && dec.force_immediate, "restore triggers force_immediate");
    CHECK(!dec.should_pace_ff, "restore grace prevents FF pacing immediately");

    // First active frame initializes cam & opens grace
    in.now_ticks += 100000;
    dec = mac_eval_pace_state(in, st);
    CHECK(st.cam_initialized, "camera initialized");
    CHECK(!dec.should_pace_ff, "still inside 500ms grace");

    // Advance past 500ms grace -> stationary galaxy FF speed 4 should pace
    in.now_ticks += grace_ticks + 1000;
    dec = mac_eval_pace_state(in, st);
    CHECK(dec.should_pace_ff, "stationary unpaused galaxy speed 4 enters FF pacing");

    // fast_hz == 0: 2 Hz drain floor (500 ms)
    last_render = in.now_ticks;
    CHECK(mac_should_skip_outer_render(
              dec, in.now_ticks + (ff_drain_ticks - 1), last_render, 0, 0,
              min_drain_ticks, ff_drain_ticks, &is_min) && !is_min,
          "fast_hz==0 skips FF render < 500ms");
    CHECK(!mac_should_skip_outer_render(
              dec, in.now_ticks + ff_drain_ticks, last_render, 0, 0,
              min_drain_ticks, ff_drain_ticks, &is_min),
          "fast_hz==0 drains FF render >= 500ms (2Hz floor)");

    // fast_hz == 30: paces to 30 Hz
    CHECK(mac_should_skip_outer_render(
              dec, last_render + (pace_30hz_ticks - 1), last_render, 30, pace_30hz_ticks,
              min_drain_ticks, ff_drain_ticks, &is_min),
          "fast_hz==30 skips < 33.3ms");
    CHECK(!mac_should_skip_outer_render(
              dec, last_render + pace_30hz_ticks, last_render, 30, pace_30hz_ticks,
              min_drain_ticks, ff_drain_ticks, &is_min),
          "fast_hz==30 renders >= 33.3ms");

    // fast_hz == -1: NEVER paces visible window
    CHECK(!mac_should_skip_outer_render(
              dec, last_render + 10, last_render, -1, 0,
              min_drain_ticks, ff_drain_ticks, &is_min),
          "fast_hz==-1 never skips visible frames");

    // 3. Pause immediately drops back to full native FPS
    in.game_paused = 1;
    dec = mac_eval_pace_state(in, st);
    CHECK(!dec.should_pace_ff, "paused never paces FF");
    in.game_paused = 0;

    // 4. Slow/Normal speed never paces FF
    in.game_speed = 2;
    dec = mac_eval_pace_state(in, st);
    CHECK(!dec.should_pace_ff, "speed <= 2 never paces FF");
    in.game_speed = 4;

    // 5. Camera movement or user input wakes native FPS for 500ms grace
    in.cam_pos[0] += 0.5f;
    dec = mac_eval_pace_state(in, st);
    CHECK(dec.force_immediate && !dec.should_pace_ff, "camera move wakes native FPS immediately");

    in.now_ticks += grace_ticks + 1000;
    dec = mac_eval_pace_state(in, st);
    CHECK(dec.should_pace_ff, "after 500ms quiet resumes FF pacing");

    in.user_input_active = true;
    dec = mac_eval_pace_state(in, st);
    CHECK(dec.force_immediate && !dec.should_pace_ff, "user input wakes native FPS immediately");
    in.user_input_active = false;
    in.now_ticks += (grace_ticks / 2);
    dec = mac_eval_pace_state(in, st);
    CHECK(!dec.should_pace_ff, "250ms into 500ms grace stays native FPS");

    // 6. Solar system view wakes & suppresses FF pacing
    in.now_ticks += grace_ticks;
    in.viewed_system_id = 42;
    dec = mac_eval_pace_state(in, st);
    CHECK(dec.force_immediate && !dec.should_pace_ff, "system switch wakes immediately");
    in.now_ticks += grace_ticks * 4;
    dec = mac_eval_pace_state(in, st);
    CHECK(!dec.should_pace_ff, "solar-system view stays unthrottled 60+ Hz");
}

void test_smooth_interact_budget() {
    std::printf("[3/8] Testing S6R7 smooth camera/zoom/system-switch 16ms frame budget...\n");
    {
        EnvGuard g1("MTS_RENDER_SMOOTH_TICK_MS");
        EnvGuard g2("MTS_SMOOTH_INTERACT_TICK_MS");
        EnvGuard g3("MTS_RENDER_SMOOTH_MS");
        EnvGuard g4("MTS_SMOOTH_INTERACT_MS");
        g1.set("25");
        g2.unset();
        g3.set("9999");
        g4.unset();
        int32_t b_ms = 0, h_ms = 0;
        mac_resolve_smooth_config(&b_ms, &h_ms);
        CHECK(b_ms == 16 && h_ms == 2000, "smooth config clamps [1,16] and [0,2000]");

        g1.unset();
        g2.set("7");
        g3.unset();
        g4.set("220");
        mac_resolve_smooth_config(&b_ms, &h_ms);
        CHECK(b_ms == 7 && h_ms == 220, "legacy MTS_SMOOTH_INTERACT_* fallback works");
    }

    const int64_t frq = 24000000LL;
    bool    init = false;
    int32_t last_sys = -2;
    float   last_vp[16]{};
    float   last_pos[3]{};
    int64_t last_sample = 0;
    float   vp[16]{};
    float   pos[3]{ 10.0f, 20.0f, 30.0f };
    vp[0] = 1.0f;

    bool sys_sw = false, moved = false, lock_sup = false;
    CHECK(!mac_eval_smooth_cam_trigger(
              1000, frq / 70, -1, vp, pos, true, false, false,
              &init, &last_sys, last_vp, last_pos, &last_sample,
              &sys_sw, &moved, &lock_sup) && init,
          "cold cam init does not false-trigger");

    // System switch triggers even if cursor not inside
    CHECK(mac_eval_smooth_cam_trigger(
              2000, frq / 70, 5, vp, pos, false, true, false,
              &init, &last_sys, last_vp, last_pos, &last_sample,
              &sys_sw, &moved, &lock_sup) && sys_sw,
          "solar-system entry triggers smooth burst");

    // Entity lock-on translation without input or rotation is suppressed
    pos[0] += 5.0f;
    CHECK(!mac_eval_smooth_cam_trigger(
              3000, frq / 70, 5, vp, pos, true, true, false,
              &init, &last_sys, last_vp, last_pos, &last_sample,
              &sys_sw, &moved, &lock_sup) && moved && lock_sup,
          "camera lock-on drift suppressed without user drag or orbit");

    // Unlocked or orbit rotation triggers smoothly
    vp[1] += 0.02f;
    CHECK(mac_eval_smooth_cam_trigger(
              4000, frq / 70, 5, vp, pos, true, true, false,
              &init, &last_sys, last_vp, last_pos, &last_sample,
              &sys_sw, &moved, &lock_sup) && !lock_sup,
          "orbit rotation while locked still triggers smooth burst");

    // Cumulative 10ms budget inside 16ms frame
    const int64_t frame_p  = (frq * 16) / 1000;
    const int64_t budget_p = (frq * 10) / 1000;
    const int64_t smooth_until = frq * 5 + (frq * 150) / 1000;
    bool win_act = false;
    int64_t win_start = 0, sim_used = 0, est_sub = 0, last_day = 0;
    uint32_t ticks_in_win = 0;

    int64_t now = frq * 5;
    // Tick #0 starts window -> always allowed
    CHECK(!mac_smooth_budget_should_defer(
              now, smooth_until, frame_p, budget_p, true, true, 0, 4, 0, false,
              &win_act, &win_start, &sim_used, &ticks_in_win, 0, est_sub, last_day),
          "tick #0 in new 16ms frame window always allowed");
    mac_smooth_budget_record_tick(
        now, (frq * 4) / 1000, false,
        &win_act, &win_start, &sim_used, &ticks_in_win, &est_sub, &last_day);

    now += (frq * 4) / 1000;
    // Before frame render -> must defer so at least 1 smooth frame draws
    CHECK(mac_smooth_budget_should_defer(
              now, smooth_until, frame_p, budget_p, true, true, 0, 4, 0, false,
              &win_act, &win_start, &sim_used, &ticks_in_win, 0, est_sub, last_day),
          "defers if rendered_since_tick == 0");

    // Frame rendered, 4ms used + 4ms est <= 10ms budget -> allowed
    CHECK(!mac_smooth_budget_should_defer(
              now, smooth_until, frame_p, budget_p, true, true, 0, 4, 0, false,
              &win_act, &win_start, &sim_used, &ticks_in_win, 1, est_sub, last_day),
          "allows tick #1 when est fits within 10ms budget");

    // Record heavy day tick (8ms) -> total 12ms > 10ms -> must defer until next 16ms frame
    mac_smooth_budget_record_tick(
        now, (frq * 8) / 1000, true,
        &win_act, &win_start, &sim_used, &ticks_in_win, &est_sub, &last_day);
    now += (frq * 8) / 1000;
    CHECK(mac_smooth_budget_should_defer(
              now, smooth_until, frame_p, budget_p, true, true, 0, 4, 0, true,
              &win_act, &win_start, &sim_used, &ticks_in_win, 1, est_sub, last_day),
          "defers once 10ms cumulative budget exhausted");

    // Advance past 16ms window -> rolls cleanly
    now = frq * 5 + frame_p + 10;
    CHECK(!mac_smooth_budget_should_defer(
              now, smooth_until, frame_p, budget_p, true, true, 0, 4, 0, true,
              &win_act, &win_start, &sim_used, &ticks_in_win, 1, est_sub, last_day),
          "new 16ms frame window resets cumulative budget");
}

void test_cull_icons_core() {
    std::printf("[4/8] Testing S6R2a CullIcons persistent scratch, HFA GetRect, transitive clustering & sort...\n");
    uintptr_t vt_normal[16]{};
    vt_normal[0x38 / 8] = reinterpret_cast<uintptr_t>(&fake_icon_get_group_fast);
    vt_normal[0x40 / 8] = reinterpret_cast<uintptr_t>(&fake_icon_get_sort_key);
    vt_normal[0x48 / 8] = reinterpret_cast<uintptr_t>(&fake_icon_get_rect);
    vt_normal[0x68 / 8] = reinterpret_cast<uintptr_t>(&fake_icon_should_cull_fast);

    uintptr_t vt_gal[16]{};
    std::memcpy(vt_gal, vt_normal, sizeof(vt_gal));
    vt_gal[0x38 / 8] = reinterpret_cast<uintptr_t>(&fake_icon_get_group_gal);

    // 6 icons:
    //   0,1,2 in group 0: transitive merge! 0 overlaps 1, 2 doesn't overlap 0 or 1 initially
    //      wait: make 0=(0,0,10,10), 1=(20,0,10,10), 2=(8,0,14,10) so 0 & 2 overlap, merged box covers 1!
    //   3 in group 1: singleton (must NOT set is_clustered!)
    //   4 in group 5 (gal): skipped
    //   5 should_cull=0: skipped even though rect overlaps cluster 0
    FakeMapIcon ic[6]{};
    for (int i = 0; i < 6; ++i) {
        ic[i].vtable       = vt_normal;
        ic[i].should_cull  = 1;
        ic[i].is_clustered = 1; // verify cleared when singleton/uncullable
    }
    ic[0].test_group = 0; ic[0].test_sort_key = 300; ic[0].test_rect = { 0.0f,  0.0f, 10.0f, 10.0f };
    ic[1].test_group = 0; ic[1].test_sort_key = 100; ic[1].test_rect = { 13.0f, 0.0f, 10.0f, 10.0f };
    ic[2].test_group = 0; ic[2].test_sort_key = 200; ic[2].test_rect = { 9.0f,  0.0f, 8.0f,  10.0f };
    ic[3].test_group = 1; ic[3].test_sort_key = 50;  ic[3].test_rect = { 500.0f, 500.0f, 12.0f, 12.0f };
    ic[4].vtable     = vt_gal;
    ic[4].test_group = 5; ic[4].test_sort_key = 1;   ic[4].test_rect = { 0.0f, 0.0f, 10.0f, 10.0f };
    ic[5].should_cull = 0; ic[5].test_group = 0;     ic[5].test_rect = { 0.0f, 0.0f, 10.0f, 10.0f };

    uint8_t* ptrs[6]{};
    for (int i = 0; i < 6; ++i) ptrs[i] = reinterpret_cast<uint8_t*>(&ic[i]);

    MacCullIconsScratch scratch{};
    MacCullIconsCallbacks cb{};
    cb.fn_should_cull_fast = vt_normal[0x68 / 8];
    cb.fn_gal_group_fast   = vt_gal[0x38 / 8];
    cb.apply_pos           = &fake_icon_apply_pos;

    MacCullIconsMetrics met{};
    mac_cull_icons_core(ptrs, 6, scratch, cb, &met);

    CHECK(met.icons_scanned == 6u, "6 icons scanned");
    CHECK(met.gal_icons_skipped == 1u, "1 galactic icon skipped via devirt fast path");
    CHECK(met.clusters_applied == 1u, "transitive merge yields 1 cluster");
    CHECK(met.singletons_elided == 1u, "1 singleton elided");
    CHECK(ic[0].is_clustered == 1 && ic[1].is_clustered == 1 && ic[2].is_clustered == 1,
          "all 3 merged cluster icons positioned");
    CHECK(ic[3].is_clustered == 0 && ic[4].is_clustered == 0 && ic[5].is_clustered == 0,
          "singleton, gal icon, and non-cull icon cleared/untouched");
    // Sort order: ic[1] (key=100) < ic[2] (key=200) < ic[0] (key=300), each height=10
    CHECK(ic[1].clustered_pos[1] < ic[2].clustered_pos[1] &&
          ic[2].clustered_pos[1] < ic[0].clustered_pos[1],
          "cluster vertical stack matches ascending uint64_t sort key order");
    CHECK(std::fabs(ic[1].clustered_pos[0] - ic[0].clustered_pos[0]) < 1e-4f,
          "cluster X centers aligned");
}

void test_gal_compaction_and_grid() {
    std::printf("[5/8] Testing S6R6 vtable/sorted-set compaction & screen-grid culling...\n");
    struct Obj { uintptr_t vt; int id; };
    const uintptr_t kGalVt   = 0x11110000ULL;
    const uintptr_t kOtherVt = 0x22220000ULL;
    Obj objs[6] = {
        {kGalVt, 0}, {kOtherVt, 1}, {kGalVt, 2}, {kOtherVt, 3}, {kOtherVt, 4}, {kGalVt, 5}
    };
    void* arr[6] = { &objs[0], &objs[1], &objs[2], &objs[3], &objs[4], &objs[5] };
    const int32_t new_n = mac_compact_ptrs_by_vtable(arr, 6, kGalVt);
    CHECK(new_n == 3 && arr[0] == &objs[1] && arr[1] == &objs[3] && arr[2] == &objs[4],
          "O(N) vtable compaction preserves order of non-galactic icons");

    // Sorted-set compaction
    void* arr2[6] = { &objs[0], &objs[1], &objs[2], &objs[3], &objs[4], &objs[5] };
    void* drops[2] = { &objs[1], &objs[4] };
    if (drops[0] > drops[1]) std::swap(drops[0], drops[1]);
    const int32_t n2 = mac_compact_ptrs_by_sorted_set(arr2, 6, drops, 2);
    CHECK(n2 == 4 && arr2[0] == &objs[0] && arr2[1] == &objs[2] &&
          arr2[2] == &objs[3] && arr2[3] == &objs[5],
          "sorted-set compaction removes exact drops");

    // 4x4 grid with scale=1.0 (-500..+500 -> bin 250 units wide). Activate cell (gx=2, gz=1) => x in [0,250), z in [-250,0)
    uint8_t grid[16]{};
    grid[1 * 4 + 2] = 1u;
    const float pos_on[3]  = { 100.0f, 0.0f, -100.0f };
    const float pos_off[3] = { -400.0f, 0.0f, 300.0f };
    const float pos_oob[3] = { 9999.0f, 0.0f, -100.0f }; // clamps to gx=3, gz=1 -> inactive
    CHECK(mac_is_pos_on_screen_grid(grid, 4, 1.0f, pos_on),   "on-screen grid cell returns true");
    CHECK(!mac_is_pos_on_screen_grid(grid, 4, 1.0f, pos_off), "off-screen grid cell returns false");
    CHECK(!mac_is_pos_on_screen_grid(grid, 4, 1.0f, pos_oob), "clamped OOB coordinate checks border cell");
}

void test_gui_collect_and_mirrors() {
    std::printf("[6/8] Testing S6R1 C2dObject CollectRenderObjects, subtree mirror & invalidation...\n");
    uintptr_t vt_std[0x300 / 8]{};
    vt_std[0x48 / 8]  = reinterpret_cast<uintptr_t>(&fake_gui_pre_collect);
    vt_std[0x68 / 8]  = reinterpret_cast<uintptr_t>(&fake_gui_ret1_b);
    vt_std[0x80 / 8]  = reinterpret_cast<uintptr_t>(&fake_gui_is_vis_b1);
    vt_std[0x98 / 8]  = reinterpret_cast<uintptr_t>(&fake_gui_hit_test);
    vt_std[0x2c0 / 8] = reinterpret_cast<uintptr_t>(&fake_gui_cvis_f8);

    uintptr_t vt_custom[0x300 / 8]{};
    std::memcpy(vt_custom, vt_std, sizeof(vt_custom));
    vt_custom[0x68 / 8] = reinterpret_cast<uintptr_t>(&fake_gui_should_render_flag14f);

    uintptr_t vt_custom_ret[0x300 / 8]{};
    std::memcpy(vt_custom_ret, vt_std, sizeof(vt_custom_ret));
    vt_custom_ret[0x68 / 8] = reinterpret_cast<uintptr_t>(&fake_gui_custom_render);

    uint32_t vis_counter_ref = 0, vis_counter_mir = 0;
    const uint64_t hit_a[2] = { 0xCAFEu, 0xBEEFu };
    const float    hit_b[3] = { 1.5f, 2.5f, 3.5f };

    FakeGuiGfx gfx{};
    gfx.win_w   = 1920;
    gfx.win_h   = 1080;
    gfx.scale_x = 1.0f;
    gfx.scale_y = 1.0f;
    gfx.vp_w    = 1920;
    gfx.vp_h    = 1080;
    gfx.vp_x    = 0;
    gfx.vp_y    = 0;
    gfx.mouse_x = 100.25f;
    gfx.mouse_y = 200.75f;

    // Build root container with 320 giant siblings, some having 2-deep children and clip modes
    FakeGuiNode root{};
    root.vtable       = vt_std;
    root.is_visible   = 1;
    root.children_vis = 1;

    constexpr int kNumSibs = 320;
    std::vector<FakeGuiNode> sibs(kNumSibs);
    std::vector<FakeGuiNode> children(kNumSibs);
    for (int i = 0; i < kNumSibs; ++i) {
        auto& s = sibs[i];
        s.vtable            = (i % 17 == 0) ? vt_custom_ret : ((i % 7 == 0) ? vt_custom : vt_std);
        s.custom_ret_render = (i % 34 == 0) ? 1u : 0u;
        s.pos[0]            = static_cast<float>(i);
        s.pos[1]            = static_cast<float>(i * 2);
        s.is_visible        = (i % 3 != 0) ? 1u : 0u;
        s.children_vis      = (i % 5 == 0) ? 1u : 0u;
        s.sso_text_flag     = (i % 14 == 0) ? 1 : -1;
        s.long_text_ptr     = (i % 21 == 0) ? 0x1234ULL : 0ULL;
        s.clip_mode         = (i % 11 == 0) ? 1u : ((i % 13 == 0) ? 2u : 0u);
        s.clip_rect[0]      = 0;
        s.clip_rect[1]      = 0;
        s.clip_rect[2]      = 500;
        s.clip_rect[3]      = 500;
        s.hover_extra       = (i % 4 == 0) ? 1ULL : 0ULL;
        s.custom_hit        = (i % 8 == 0) ? 1u : 0u;
        s.skip_hit_test     = (i % 16 == 0) ? 1u : 0u;
        fake_link_child(&root, &s);

        auto& c = children[i];
        c.vtable            = vt_std;
        c.pos[0]            = 3.0f;
        c.pos[1]            = 4.0f;
        c.is_visible        = 1u;
        c.children_vis      = 0u;
        c.hover_extra       = 1ULL;
        c.custom_hit        = 1u;
        fake_link_child(&s, &c);
    }

    FakeCArray out_r_ref, out_h_ref, out_e_ref;
    FakeCArray out_r_mir, out_h_mir, out_e_mir;
    float pmat[16]{};
    pmat[0] = pmat[5] = pmat[10] = pmat[15] = 1.0f;
    pmat[12] = 10.0f;
    pmat[13] = 20.0f;

    MacGuiCollectCallbacks cb{};
    cb.fn_is_visible      = vt_std[0x80 / 8];
    cb.fn_children_vis    = vt_std[0x2c0 / 8];
    cb.fn_children_ret1   = 0;
    cb.fn_ret_true        = vt_std[0x68 / 8];
    cb.fn_ret_false       = reinterpret_cast<uintptr_t>(&fake_gui_ret0);
    cb.fn_should_render_f = vt_custom[0x68 / 8];
    cb.hit_const_a        = hit_a;
    cb.hit_const_b        = hit_b;
    cb.push_back_slow     = &fake_carray_push_back;

    // Serial reference run (no mirrors)
    cb.visible_counter = &vis_counter_ref;
    MacGuiCollectMetrics ref_m{};
    mac_collect_render_objects_core(
        reinterpret_cast<uint8_t*>(&gfx), pmat,
        reinterpret_cast<uint8_t*>(root.first_child),
        nullptr, &out_r_ref, &out_h_ref, &out_e_ref, cb, &ref_m, nullptr);

    // Mirrored run: frame 1 discovers & promotes, frame 2 captures, frame 3 hits subtree snapshot
    MacSiblingMirrorTable tbl{};
    cb.visible_counter = &vis_counter_mir;
    for (int frame = 0; frame < 4; ++frame) {
        out_r_mir.clear();
        out_h_mir.clear();
        out_e_mir.clear();
        vis_counter_mir = 0;
        MacGuiCollectMetrics mm{};
        mac_collect_render_objects_core(
            reinterpret_cast<uint8_t*>(&gfx), pmat,
            reinterpret_cast<uint8_t*>(root.first_child),
            nullptr, &out_r_mir, &out_h_mir, &out_e_mir, cb, &mm, &tbl);

        CHECK(vis_counter_mir == vis_counter_ref, "visible_counter matches reference on every frame");
        CHECK(out_r_mir.size == out_r_ref.size &&
              std::memcmp(out_r_mir.data, out_r_ref.data, static_cast<size_t>(out_r_ref.size) * sizeof(void*)) == 0,
              "out_render bit-exact with reference");
        CHECK(out_h_mir.size == out_h_ref.size &&
              std::memcmp(out_h_mir.data, out_h_ref.data, static_cast<size_t>(out_h_ref.size) * sizeof(void*)) == 0,
              "out_hover bit-exact with reference");
        CHECK(out_e_mir.size == out_e_ref.size &&
              std::memcmp(out_e_mir.data, out_e_ref.data, static_cast<size_t>(out_e_ref.size) * sizeof(void*)) == 0,
              "out_extra bit-exact with reference");
    }

    CHECK(tbl.active_count.load() == 1u, "giant container promoted to mirror slot");
    CHECK(tbl.subtree_rebuilds >= 1u && tbl.subtree_hits >= 1u, "subtree flat DFS rebuilt and hit");
    CHECK(sibs[8].last_b_val.x == 1.5f && sibs[8].last_b_val.y == 2.5f && sibs[8].last_b_val.z == 3.5f,
          "AAPCS64 MacVec3f passed accurately to HitTest in s2..s4");

    // Mutate child visibility & unlink one child -> invalidation must trigger clean rebuild
    const uint64_t prev_sub_rebuilds = tbl.subtree_rebuilds;
    children[5].is_visible = 0u;
    mac_mirror_invalidate_node(tbl, &children[5], false, false);
    out_r_ref.clear(); out_h_ref.clear(); out_e_ref.clear(); vis_counter_ref = 0;
    cb.visible_counter = &vis_counter_ref;
    mac_collect_render_objects_core(
        reinterpret_cast<uint8_t*>(&gfx), pmat,
        reinterpret_cast<uint8_t*>(root.first_child),
        nullptr, &out_r_ref, &out_h_ref, &out_e_ref, cb, nullptr, nullptr);

    out_r_mir.clear(); out_h_mir.clear(); out_e_mir.clear(); vis_counter_mir = 0;
    cb.visible_counter = &vis_counter_mir;
    mac_collect_render_objects_core(
        reinterpret_cast<uint8_t*>(&gfx), pmat,
        reinterpret_cast<uint8_t*>(root.first_child),
        nullptr, &out_r_mir, &out_h_mir, &out_e_mir, cb, nullptr, &tbl);

    CHECK(tbl.subtree_rebuilds > prev_sub_rebuilds, "invalidating grandchild rebuilt subtree snapshot");
    CHECK(out_r_mir.size == out_r_ref.size && vis_counter_mir == vis_counter_ref,
          "post-invalidation render output matches live mutated reference");

    // Destroy root clears mirror slot
    mac_mirror_invalidate_node(tbl, &root, false, true);
    CHECK(tbl.active_count.load() == 0u, "destroy_node clears mirror slot cleanly");
}

#if MTS_HAS_FULL_MAC_CORE
__attribute__((noinline))
int dummy_render_target(int x) {
    asm volatile("" : "+r"(x));
    return x * 3 + 7;
}
using DummyRenderFn = int (*)(int);
DummyRenderFn g_orig_dummy_render = nullptr;
std::atomic<int> g_detour_hits{0};
int detour_dummy_render(int x) {
    g_detour_hits.fetch_add(1, std::memory_order_relaxed);
    return g_orig_dummy_render(x) + 100;
}
#endif

void test_app_nap_and_lifecycle() {
    std::printf("[7/8] Testing live NSProcessInfo App Nap token & module lifecycle...\n");
    void* tok = mac_acquire_app_nap_token("MTS Unit Test Activity");
    CHECK(tok != nullptr, "mac_acquire_app_nap_token() returned valid NSProcessInfo token");
    mac_release_app_nap_token(tok);
    mac_release_app_nap_token(nullptr);
    ++g_pass;

    // Default MTS_DISABLE_APP_NAP=1 even when MTS_OPT_RENDER unset -> acquires token with 0 hooks
    {
        EnvGuard g_ren("MTS_OPT_RENDER");
        EnvGuard g_s6("MTS_OPT_S6_RENDER");
        EnvGuard g_hz("MTS_RENDER_FAST_HZ");
        EnvGuard g_nap("MTS_DISABLE_APP_NAP");
        g_ren.unset();
        g_s6.unset();
        g_hz.unset();
        g_nap.unset();

        MacContext ctx{};
        ctx.topo.p_cores   = 8;
        ctx.topo.cntfrq_hz = mac_cntfrq_hz();
        MacModuleStatus st = init_opt_mac_render(ctx);
        CHECK(st.enabled && st.installed && st.hooks_ok == 0u,
              "default MTS_DISABLE_APP_NAP=1 enabled & acquires App Nap token with 0 text hooks");
        CHECK(mac_should_allow_midtick_render(),
              "midtick pregate defaults to allow when render pacing off");
        shutdown_opt_mac_render();

        // Explicit disable
        g_nap.set("0");
        MacModuleStatus st_off = init_opt_mac_render(ctx);
        CHECK(!st_off.enabled && !st_off.installed,
              "MTS_OPT_RENDER unset + MTS_DISABLE_APP_NAP=0 cleanly disables module");
        shutdown_opt_mac_render();

        // Enabled pacing + App Nap with exe_base=0 exercises full config + pool setup + clean shutdown
        g_ren.set("1");
        g_hz.set("30");
        g_nap.set("1");
        MacModuleStatus st_on = init_opt_mac_render(ctx);
        CHECK(st_on.enabled && st_on.installed && std::strstr(st_on.detail, "app_nap=1") != nullptr,
              "MTS_OPT_RENDER=1 MTS_RENDER_FAST_HZ=30 MTS_DISABLE_APP_NAP=1 sets app_nap=1");
        CHECK(mac_should_allow_midtick_render(), "midtick pregate allows when exe_base == 0");
        shutdown_opt_mac_render();
    }

#if MTS_HAS_FULL_MAC_CORE
    uintptr_t dummy_exe_base = reinterpret_cast<uintptr_t>(&dummy_render_target) & ~0x3FFFULL;
    CHECK(mac_hook_init(dummy_exe_base, nullptr), "mac_hook_init succeeds on live M1 Pro page");
    const uint8_t* fn_bytes = reinterpret_cast<const uint8_t*>(&dummy_render_target);
    uint8_t sig[12]{};
    std::memcpy(sig, fn_bytes, 12);
    CHECK(mac_install_detour(
              "TestDummyRender",
              reinterpret_cast<uintptr_t>(&dummy_render_target),
              sig,
              reinterpret_cast<void*>(&detour_dummy_render),
              reinterpret_cast<void**>(&g_orig_dummy_render)),
          "mac_install_detour succeeds via W^X mach_vm_remap on M1 Pro");
    CHECK(dummy_render_target(10) == 137 && g_detour_hits.load() == 1,
          "live ARM64 detour + relocated stolen-insn trampoline executes cleanly");
    mac_uninstall_all_hooks();
    CHECK(dummy_render_target(10) == 37,
          "mac_uninstall_all_hooks restores original bytes cleanly");
    CHECK(mac_env_bool("NON_EXISTENT_TEST_KEY", true), "mac_config linkage works");
#endif
}

void test_rva_and_layout_invariants() {
    std::printf("[8/8] Testing arm64 RVA alignment, struct invariants & scheduler boundary...\n");
    const uintptr_t our_rvas[] = {
        render_rva::kRvaAppUpdateOneFrame,
        render_rva::kRvaInGameIdlerRender,
        render_rva::kRvaUpdateTickSpeed,
        render_rva::kRvaCollectRenderObjects,
        render_rva::kRvaC2dObjDtor,
        render_rva::kRvaC2dObjUnlink,
        render_rva::kRvaC2dObjAttachBack,
        render_rva::kRvaC2dObjAttachFront,
        render_rva::kRvaC2dObjInsertAfter,
        render_rva::kRvaMapIconCullIcons,
        render_rva::kRvaMapIconMgrUpdate,
        render_rva::kRvaUpdateGalObjIcons,
        render_rva::kRvaUpdateGalIconArray,
        render_rva::kRvaGuiHandleInput,
    };
    const size_t n = sizeof(our_rvas) / sizeof(our_rvas[0]);
    CHECK(n == 14u, "14 audited render RVAs");
    bool aligned_ok = true;
    bool unique_ok  = true;
    bool sched_ok   = true;
    for (size_t i = 0; i < n; ++i) {
        if ((our_rvas[i] & 3u) != 0u) aligned_ok = false;
        if (our_rvas[i] == 0x00973d5cu || our_rvas[i] == 0x007b3ddcu) sched_ok = false;
        for (size_t j = i + 1; j < n; ++j) {
            if (our_rvas[i] == our_rvas[j]) unique_ok = false;
        }
    }
    CHECK(aligned_ok, "all 14 RVAs are 4-byte ARM64 aligned");
    CHECK(unique_ok,  "all 14 RVAs are mutually disjoint");
    CHECK(sched_ok,   "zero collision with mac-amp-sched 0x00973d5c / 0x007b3ddc");
    CHECK(kAppleCacheLine == 128u, "Apple Silicon 128B cache line constant");
}

} // namespace

int main() {
    std::printf("=== TrueMultiThreadingStellaris Stage M4A (opt_mac_render) Unit Tests ===\n");
    test_cntvct_timer();
    test_pacing_state_machine();
    test_smooth_interact_budget();
    test_cull_icons_core();
    test_gal_compaction_and_grid();
    test_gui_collect_and_mirrors();
    test_app_nap_and_lifecycle();
    test_rva_and_layout_invariants();

    std::printf("Summary: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
