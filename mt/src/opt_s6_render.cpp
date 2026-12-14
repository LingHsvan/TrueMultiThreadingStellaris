#include "opt_s6_render.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <intrin.h>
#include <new>
#include <xmmintrin.h>

namespace mts {

namespace {

using CollectRenderObjectsFn = void(__fastcall*)(
    void* gui_gfx,
    const float* parent_mat,
    void* first_node,
    const int32_t* clip_rect,
    void* out_render,
    void* out_hover,
    void* out_extra);
using GuiObjDtorFn           = void(__fastcall*)(void* self);
using GuiObjUnlinkFn         = void(__fastcall*)(void* self);
using GuiObjAttachFn         = void(__fastcall*)(void* self, void* target);
using MapIconCullIconsFn     = void(__fastcall*)(void* mgr);
using MapIconMgrUpdateFn     = void(__fastcall*)(void* mgr);
using GuiHandleInputFn       = void(__fastcall*)(void* gui, void* mouse, void* arg3, void* events);
using AppUpdateOneFrameFn    = void(__fastcall*)(void* app, uint8_t b_outer_loop);
using InGameIdlerRenderFn    = void(__fastcall*)(void* idler, uint8_t b_allow_throttle);
using UpdateGalObjIconsFn    = void(__fastcall*)(void* mgr);
using UpdateGalIconArrayFn   = void(__fastcall*)(void* gal_icons, void* pool, void* all_icons);
using UpdateTickSpeedFn      = uint8_t(__fastcall*)(void* idler, float dt);
using CArrayPushBackFn       = void*(__fastcall*)(void* arr, void** elem);
using CArrayInsertAtFn       = void(__fastcall*)(void* arr, int32_t idx, void** elem);
using IsPosOnScreenGridFn    = uint8_t(__fastcall*)(void* mgr, const float* pos3);
using GalIconParallelForFn   = void(__fastcall*)(void* desc, void** pp_array, void* pdx_pool);
using GetDoubleClickTimeFn   = UINT(WINAPI*)();

// ============================================================================
// Persistent CCD0-Pinned Worker Pool (Race-Free Generation Barrier, 0 Heap Alloc)
// Identical proven design to S5DailyWorkerPool.
// ============================================================================

class S6RenderWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers);

    void configure(uint32_t total_threads, uint64_t affinity_mask, bool is_amd) noexcept {
        total_threads_ = (total_threads < 1u) ? 1u : (total_threads > 12u ? 12u : total_threads);
        affinity_mask_ = affinity_mask;
        is_amd_        = is_amd;
    }

    uint32_t total_threads() const noexcept { return total_threads_; }

    void ensure_started() noexcept {
        if (started_.load(std::memory_order_acquire)) return;
        AcquireSRWLockExclusive(&lock_);
        if (!started_.load(std::memory_order_relaxed) && !stopping_.load(std::memory_order_acquire)) {
            const uint32_t bg_count = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
            workers_.reserve(bg_count);
            for (uint32_t i = 0; i < bg_count; ++i) {
                auto* arg = new (std::nothrow) WorkerArg{ this, i + 1u };
                if (!arg) break;
                HANDLE h = CreateThread(nullptr, 0, &S6RenderWorkerPool::thread_proc, arg, 0, nullptr);
                if (!h) {
                    delete arg;
                    break;
                }
                if (affinity_mask_ != 0) {
                    SetThreadAffinityMask(h, static_cast<DWORD_PTR>(affinity_mask_));
                }
                workers_.push_back(h);
            }
            active_total_ = static_cast<uint32_t>(workers_.size()) + 1u;
            started_.store(true, std::memory_order_release);
        }
        ReleaseSRWLockExclusive(&lock_);
    }

    void run_parallel(TaskFn fn, void* ctx, uint32_t max_workers) noexcept {
        if (max_workers <= 1u || total_threads_ <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }
        ensure_started();
        const uint32_t n = (active_total_ < max_workers) ? active_total_ : max_workers;
        if (n <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }

        const uint32_t bg = active_total_ - 1u;
        job_fn_          = fn;
        job_ctx_         = ctx;
        job_num_workers_ = n;
        remaining_.store(bg, std::memory_order_release);

        {
            AcquireSRWLockExclusive(&lock_);
            gen_.fetch_add(1u, std::memory_order_release);
            if (sleeping_count_.load(std::memory_order_acquire) > 0u) {
                WakeAllConditionVariable(&cv_);
            }
            ReleaseSRWLockExclusive(&lock_);
        }

        // Main thread executes worker slice 0
        fn(ctx, 0u, n);

        // Brief Zen-calibrated spin until all background workers acknowledge this generation
        uint32_t spin = 0u;
        while (remaining_.load(std::memory_order_acquire) != 0u) {
            if (spin < 256u) {
                _mm_pause();
                ++spin;
            } else {
                SwitchToThread();
            }
        }
    }

    void shutdown(bool process_terminating) noexcept {
        if (process_terminating) return;
        stopping_.store(true, std::memory_order_release);
        if (!started_.load(std::memory_order_acquire)) return;
        AcquireSRWLockExclusive(&lock_);
        gen_.fetch_add(1u, std::memory_order_release);
        WakeAllConditionVariable(&cv_);
        ReleaseSRWLockExclusive(&lock_);
        for (HANDLE h : workers_) {
            WaitForSingleObject(h, 2000u);
            CloseHandle(h);
        }
        workers_.clear();
        started_.store(false, std::memory_order_release);
        active_total_ = 1u;
    }

private:
    struct WorkerArg {
        S6RenderWorkerPool* self;
        uint32_t            idx;
    };

    static DWORD WINAPI thread_proc(LPVOID lp) {
        auto* arg  = static_cast<WorkerArg*>(lp);
        auto* self = arg->self;
        const uint32_t my_idx = arg->idx;
        delete arg;

        uint64_t seen_gen = 0u;
        for (;;) {
            uint64_t cur_gen = self->gen_.load(std::memory_order_acquire);
            if (cur_gen == seen_gen) {
                // Brief spin (~3-4 us) before sleeping on CV to catch back-to-back GUI/HandleInput bursts
                bool woke = false;
                for (uint32_t s = 0u; s < 160u; ++s) {
                    _mm_pause();
                    cur_gen = self->gen_.load(std::memory_order_acquire);
                    if (cur_gen != seen_gen || self->stopping_.load(std::memory_order_acquire)) {
                        woke = true;
                        break;
                    }
                }
                if (!woke) {
                    AcquireSRWLockExclusive(&self->lock_);
                    self->sleeping_count_.fetch_add(1u, std::memory_order_acq_rel);
                    while (self->gen_.load(std::memory_order_acquire) == seen_gen &&
                           !self->stopping_.load(std::memory_order_acquire)) {
                        SleepConditionVariableSRW(&self->cv_, &self->lock_, INFINITE, 0);
                    }
                    self->sleeping_count_.fetch_sub(1u, std::memory_order_acq_rel);
                    cur_gen = self->gen_.load(std::memory_order_acquire);
                    ReleaseSRWLockExclusive(&self->lock_);
                }
            }
            if (self->stopping_.load(std::memory_order_acquire)) {
                break;
            }
            seen_gen = cur_gen;
            if (my_idx < self->job_num_workers_ && self->job_fn_) {
                self->job_fn_(self->job_ctx_, my_idx, self->job_num_workers_);
            }
            self->remaining_.fetch_sub(1u, std::memory_order_release);
        }
        return 0;
    }

    SRWLOCK              lock_           = SRWLOCK_INIT;
    CONDITION_VARIABLE   cv_             = CONDITION_VARIABLE_INIT;
    std::vector<HANDLE>  workers_;
    uint32_t             total_threads_  = 8u;
    uint32_t             active_total_   = 1u;
    uint64_t             affinity_mask_  = 0u;
    bool                 is_amd_         = false;
    std::atomic<bool>    started_{ false };
    std::atomic<bool>    stopping_{ false };
    std::atomic<uint64_t> gen_{ 0u };
    std::atomic<uint32_t> remaining_{ 0u };
    std::atomic<uint32_t> sleeping_count_{ 0u };
    TaskFn               job_fn_          = nullptr;
    void*                job_ctx_         = nullptr;
    uint32_t             job_num_workers_ = 1u;
};

static constexpr size_t kMaxFilterWorkers = 12u;

struct S6RenderRuntime {
    uintptr_t exe_base = 0;
    MtLogFn   log_fn   = nullptr;

    bool enabled                = false;
    bool enable_gui_collect     = false;
    bool enable_gui_tree        = false;
    bool enable_cull_icons      = false;
    bool enable_map_icon_mgr    = false;
    bool enable_gal_icons       = false;
    bool enable_input_fast      = false;
    bool enable_dblclick_cache  = false;
    bool enable_render_pace     = false;
    bool enable_smooth_interact = false;

    int32_t fast_hz             = -1;  // -1 = unthrottled visible; 0 = skip all idle FF; 1..240 = Hz
    int32_t grace_ms            = 500; // native FPS grace after real Stellaris interaction
    int32_t smooth_ms           = 400; // smooth-interact tick pacing window on zoom/pan/system-entry
    int32_t smooth_tick_ms      = 50;  // min ms between ticks during active zoom/system-entry (20 ticks/s)

    int64_t qpc_freq                = 10000000;
    int64_t pace_interval_qpc       = 0;
    int64_t icon_interval_qpc       = 0;
    int64_t min_drain_interval_qpc  = 2500000; // 250 ms (4 Hz) minimized D3D11/Gfx drain floor
    int64_t ff_drain_interval_qpc   = 5000000; // 500 ms (2 Hz) fast_hz==0 D3D11/Gfx drain floor
    int64_t smooth_window_qpc       = 0;
    int64_t smooth_sys_window_qpc   = 0;
    int64_t smooth_tick_interval    = 0;

    // Original trampolines
    CollectRenderObjectsFn orig_collect_render  = nullptr;
    GuiObjDtorFn           orig_gui_dtor        = nullptr;
    GuiObjUnlinkFn         orig_gui_unlink      = nullptr;
    GuiObjAttachFn         orig_gui_attach_back = nullptr;
    GuiObjAttachFn         orig_gui_attach_frt  = nullptr;
    GuiObjAttachFn         orig_gui_ins_after   = nullptr;
    MapIconCullIconsFn     orig_cull_icons      = nullptr;
    MapIconMgrUpdateFn     orig_map_icon_update = nullptr;
    GuiHandleInputFn       orig_gui_handle_in   = nullptr;
    AppUpdateOneFrameFn    orig_update_frame    = nullptr;
    InGameIdlerRenderFn    orig_ingame_render   = nullptr;
    UpdateGalObjIconsFn    orig_update_gal_ic   = nullptr;
    UpdateGalIconArrayFn   orig_update_gal_arr  = nullptr;
    UpdateTickSpeedFn      orig_update_tick_spd = nullptr;

    // Engine helpers
    CArrayPushBackFn       fn_carray_push_back  = nullptr;
    CArrayInsertAtFn       fn_carray_insert_at  = nullptr;
    IsPosOnScreenGridFn    fn_is_pos_on_screen  = nullptr;
    GalIconParallelForFn   fn_gal_icon_pfor     = nullptr;
    S6GuiCollectCallbacks  gui_cb{};
    S6CullIconsCallbacks   cull_cb{};

    // IAT hook state (S6R4)
    uintptr_t              iat_dblclick_addr    = 0;
    GetDoubleClickTimeFn   orig_get_dblclick    = nullptr;
    bool                   iat_dblclick_patched = false;
    S6DoubleClickCache     dblclick_cache{};

    // Mid-function stub state (S6R3b)
    void*                  gui_loop_stub        = nullptr;
    bool                   gui_loop_patched     = false;

    // Persistent worker pool & per-worker scratch
    S6RenderWorkerPool     pool;
    std::vector<int32_t>   filter_buckets[kMaxFilterWorkers];

    // S6R1v3 Per-Parent Direct-Sibling Mirror table
    S6SiblingMirrorTable   sibling_mirrors{};

    // S6R6 persistent scratch
    std::vector<void*>     gal_removed_scratch;
    std::vector<void*>     gal_active_scratch;

    // Persistent scratch & pacing state (main thread only)
    S6CullIconsScratch     cull_scratch{};
    S6PaceState            pace_state{};
    HWND                   main_hwnd              = nullptr;
    bool                   in_midtick_frame       = false;
    bool                   in_outer_render        = false;
    POINT                  last_cursor_pos        = { -99999, -99999 };
    bool                   cursor_initialized     = false;
    uint64_t               last_input_poll_ms     = 0;
    bool                   cached_input_active    = false;
    uint64_t               last_iconic_poll_ms    = 0;
    bool                   cached_is_iconic       = false;
    uint64_t               pregate_cache_tsc      = 0;
    uint64_t               pregate_ttl_tsc        = 3400000ULL; // ~1.0 ms RDTSC fast-path (matches S5A7)
    bool                   pregate_cached_allow   = true;

    // S6R7 smooth-interact state
    int64_t                smooth_until_qpc       = 0;
    int64_t                last_tick_qpc          = 0;
    uint32_t               rendered_since_tick    = 1u;

    // Telemetry counters
    uint64_t gui_collect_calls       = 0;
    uint64_t gui_nodes_visited       = 0;
    uint64_t gui_nodes_skipped       = 0;
    uint64_t gui_nodes_emitted       = 0;

    uint64_t cull_icons_calls        = 0;
    uint64_t cull_icons_scanned      = 0;
    uint64_t cull_gal_skipped        = 0;
    uint64_t cull_clusters_applied   = 0;
    uint64_t cull_singletons_elided  = 0;

    uint64_t icon_mgr_calls          = 0;
    uint64_t icon_mgr_min_skipped    = 0;
    uint64_t icon_mgr_ff_skipped     = 0;

    uint64_t gal_icons_calls         = 0;
    uint64_t gal_icons_sysview_skip  = 0;
    uint64_t gal_arr_sys_bulk_prunes = 0;
    uint64_t gal_arr_offscreen_skip  = 0;
    uint64_t gal_arr_onscreen_run    = 0;

    uint64_t handle_input_calls      = 0;
    uint64_t handle_input_min_skip   = 0;
    uint64_t handle_input_mid_skip   = 0;
    uint64_t handle_input_ff_skip    = 0;
    uint64_t handle_input_evt_wakes  = 0;
    uint64_t gui_loop_calls          = 0;
    uint64_t gui_loop_par_calls      = 0;
    uint64_t gui_loop_scanned        = 0;
    uint64_t gui_loop_devirt_v38     = 0;
    uint64_t gui_loop_devirt_vd0     = 0;

    std::atomic<uint64_t> dblclick_calls{ 0 };
    std::atomic<uint64_t> dblclick_refreshes{ 0 };

    uint64_t midtick_pregate_skips   = 0;
    uint64_t midtick_frames_seen     = 0;
    uint64_t midtick_min_skipped     = 0;
    uint64_t midtick_ff_skipped      = 0;
    uint64_t outer_renders_seen      = 0;
    uint64_t outer_min_skipped       = 0;
    uint64_t outer_min_drains        = 0;
    uint64_t outer_ff_skipped        = 0;
    uint64_t native_fps_restores     = 0;
    uint64_t smooth_ticks_deferred   = 0;
    uint64_t smooth_bursts_triggered = 0;
    uint64_t cam_change_events       = 0;
    uint64_t input_active_events     = 0;
    int32_t  diag_last_viewed_sys    = -99;
    int32_t  diag_last_speed         = -1;
    uint8_t  diag_last_paused        = 255;

    uint32_t hooks_ok                = 0;
    uint32_t hooks_failed            = 0;
};

static S6RenderRuntime g_s6{};

static inline int64_t s6_qpc_now() noexcept {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

} // namespace

// Pure C++20 render/GUI/pacing algorithms shared with kernel_s6_render.cpp
#include "kernels/s6_render_kernel.inl"

namespace {

// Parallel direct-sibling visibility pre-scan worker thunk
struct S6SiblingPrescanJob {
    uint8_t* const*              siblings;
    uint8_t*                     vis_mask;
    uint32_t                     count;
    const S6GuiCollectCallbacks* cb;
};

static void s6_sibling_prescan_worker(void* ctx_p, uint32_t widx, uint32_t nw) {
    auto* job = static_cast<S6SiblingPrescanJob*>(ctx_p);
    const uint32_t n     = job->count;
    const uint32_t begin = static_cast<uint32_t>((static_cast<uint64_t>(n) * widx) / nw);
    const uint32_t end   = static_cast<uint32_t>((static_cast<uint64_t>(n) * (widx + 1u)) / nw);
    if (begin < end) {
        s6_prescan_siblings_slice(job->siblings, job->vis_mask, begin, end, *job->cb);
    }
}

static void s6_live_prescan_dispatch(
    uint8_t* const*              siblings,
    uint8_t*                     vis_mask,
    uint32_t                     count,
    const S6GuiCollectCallbacks& cb,
    void*)
{
    S6SiblingPrescanJob job{ siblings, vis_mask, count, &cb };
    const uint32_t want_w = (count >= 1024u) ? g_s6.pool.total_threads() : 4u;
    g_s6.pool.run_parallel(&s6_sibling_prescan_worker, &job, want_w);
}

// Parallel subtree Flat-DFS visibility pre-scan worker thunk
struct S6SubtreePrescanJob {
    const S6FlatGuiNode*         nodes;
    uint8_t*                     vis_mask;
    uint32_t                     count;
    const S6GuiCollectCallbacks* cb;
};

static void s6_subtree_prescan_worker(void* ctx_p, uint32_t widx, uint32_t nw) {
    auto* job = static_cast<S6SubtreePrescanJob*>(ctx_p);
    const uint32_t n     = job->count;
    const uint32_t begin = static_cast<uint32_t>((static_cast<uint64_t>(n) * widx) / nw);
    const uint32_t end   = static_cast<uint32_t>((static_cast<uint64_t>(n) * (widx + 1u)) / nw);
    if (begin < end) {
        s6_prescan_subtree_slice(job->nodes, job->vis_mask, begin, end, *job->cb);
    }
}

static void s6_live_subtree_prescan_dispatch(
    const S6FlatGuiNode*         nodes,
    uint8_t*                     vis_mask,
    uint32_t                     count,
    const S6GuiCollectCallbacks& cb,
    void*)
{
    S6SubtreePrescanJob job{ nodes, vis_mask, count, &cb };
    const uint32_t want_w = (count >= 2048u) ? g_s6.pool.total_threads() : 4u;
    g_s6.pool.run_parallel(&s6_subtree_prescan_worker, &job, want_w);
}

// Parallel HandleInput pre-filter worker thunk
struct S6GuiFilterJob {
    uint8_t* const*      elems;
    int32_t              count;
    std::vector<int32_t>* buckets;
};

static void s6_gui_filter_worker(void* ctx_p, uint32_t widx, uint32_t nw) {
    auto* job = static_cast<S6GuiFilterJob*>(ctx_p);
    const int32_t n     = job->count;
    const int32_t begin = static_cast<int32_t>((static_cast<int64_t>(n) * widx) / nw);
    const int32_t end   = static_cast<int32_t>((static_cast<int64_t>(n) * (widx + 1u)) / nw);
    auto& out = job->buckets[widx];
    out.clear();
    uint8_t* const* const elems = job->elems;
    for (int32_t i = begin; i < end; ++i) {
        if (i + 16 < end) {
            _mm_prefetch(reinterpret_cast<const char*>(elems[i + 16]), _MM_HINT_T0);
        }
        const uint8_t* const el = elems[i];
        if (el[8] == 0u && el[9] != 0u) {
            out.push_back(i);
        }
    }
}

static inline bool s6_is_true_midtick_render() noexcept {
    if (!g_s6.exe_base) return false;
    auto* const idler = *reinterpret_cast<const uint8_t* const*>(
        g_s6.exe_base + s6_render_rva::kInGameIdlerPtr);
    if (!idler) return false;
    return (*reinterpret_cast<const uint8_t*>(g_s6.exe_base + s6_render_rva::kInMidTickRenderFlag) != 0u) &&
           (*reinterpret_cast<const uint8_t*>(g_s6.exe_base + s6_render_rva::kInMidTickRenderFlag2) != 0u);
}

static inline bool s6_read_window_active() noexcept {
    if (!g_s6.exe_base) return true;
    auto* const gfx = *reinterpret_cast<const uint8_t* const*>(
        g_s6.exe_base + s6_render_rva::kGraphicsPtr);
    if (gfx && gfx[s6_render_rva::kGraphicsActiveOff] == 0u) {
        return false;
    }

    auto* const sdl_dev = *reinterpret_cast<const uint8_t* const*>(
        g_s6.exe_base + s6_render_rva::kSdlVideoDevicePtr);
    if (sdl_dev != nullptr) {
        auto* const sdl_win = *reinterpret_cast<const uint8_t* const*>(
            sdl_dev + s6_render_rva::kSdlDevWindowsOff);
        if (sdl_win != nullptr) {
            const uint32_t flags = *reinterpret_cast<const uint32_t*>(
                sdl_win + s6_render_rva::kSdlWinFlagsOff);
            if ((flags & 0x40u) != 0u) { // SDL_WINDOW_MINIMIZED
                return false;
            }
            auto* const drv = *reinterpret_cast<const uint8_t* const*>(
                sdl_win + s6_render_rva::kSdlWinDriverDataOff);
            if (drv != nullptr) {
                HWND hwnd = *reinterpret_cast<HWND const*>(
                    drv + s6_render_rva::kSdlWinDataHwndOff);
                if (hwnd != nullptr) {
                    g_s6.main_hwnd = hwnd;
                    const uint64_t now_ms = GetTickCount64();
                    if (g_s6.last_iconic_poll_ms == 0u || (now_ms - g_s6.last_iconic_poll_ms) >= 16u) {
                        g_s6.last_iconic_poll_ms = now_ms;
                        g_s6.cached_is_iconic    = (IsIconic(hwnd) != 0);
                    }
                    if (g_s6.cached_is_iconic) {
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

static inline bool s6_is_window_focused_or_cursor_inside(POINT* out_pt) noexcept {
    HWND hwnd = g_s6.main_hwnd;
    if (!hwnd) return false;
    if (GetForegroundWindow() == hwnd) {
        if (out_pt) GetCursorPos(out_pt);
        return true;
    }
    POINT pt{};
    if (GetCursorPos(&pt)) {
        if (out_pt) *out_pt = pt;
        RECT rc{};
        if (GetWindowRect(hwnd, &rc) &&
            pt.x >= rc.left && pt.x < rc.right &&
            pt.y >= rc.top  && pt.y < rc.bottom) {
            return true;
        }
    }
    return false;
}

// 16ms-throttled, Stellaris-window-scoped user input check:
// - ZERO false wakeups when moving mouse/typing in other desktop windows!
// - ZERO 2.1% win32u.dll syscall storm!
// - Catches mouse movement inside window, clicks, keys, AND WM_MOUSEWHEEL!
static bool s6_check_user_input_active() noexcept {
    const uint64_t now_ms = GetTickCount64();
    if (g_s6.last_input_poll_ms != 0u && (now_ms - g_s6.last_input_poll_ms) < 16u) {
        return g_s6.cached_input_active;
    }
    g_s6.last_input_poll_ms = now_ms;

    POINT pt{};
    if (!s6_is_window_focused_or_cursor_inside(&pt)) {
        g_s6.cached_input_active = false;
        return false;
    }

    if (!g_s6.cursor_initialized) {
        g_s6.last_cursor_pos    = pt;
        g_s6.cursor_initialized = true;
    } else if (pt.x != g_s6.last_cursor_pos.x || pt.y != g_s6.last_cursor_pos.y) {
        g_s6.last_cursor_pos     = pt;
        g_s6.cached_input_active = true;
        return true;
    }

    // QS_INPUT includes QS_MOUSE (WM_MOUSEMOVE, WM_MOUSEWHEEL, clicks) + QS_KEY
    if ((GetQueueStatus(QS_INPUT | QS_HOTKEY) & 0xFFFFu) != 0u) {
        g_s6.cached_input_active = true;
        return true;
    }

    // Only poll async key state when Stellaris actually holds foreground focus
    if (g_s6.main_hwnd && GetForegroundWindow() == g_s6.main_hwnd) {
        static constexpr int kWatchKeys[] = {
            VK_LBUTTON, VK_RBUTTON, VK_MBUTTON,
            VK_SPACE, VK_ESCAPE, VK_RETURN, VK_TAB,
            'W', 'A', 'S', 'D', 'Q', 'E',
            VK_UP, VK_DOWN, VK_LEFT, VK_RIGHT,
            VK_OEM_PLUS, VK_OEM_MINUS, VK_ADD, VK_SUBTRACT
        };
        for (int vk : kWatchKeys) {
            if ((GetAsyncKeyState(vk) & 0x8000) != 0) {
                g_s6.cached_input_active = true;
                return true;
            }
        }
    }

    g_s6.cached_input_active = false;
    return false;
}

static inline void s6_bump_smooth_interact(int64_t now_qpc, bool is_sys_switch) noexcept {
    if (!g_s6.enable_smooth_interact) return;
    const int64_t target = now_qpc + (is_sys_switch ? g_s6.smooth_sys_window_qpc : g_s6.smooth_window_qpc);
    if (now_qpc >= g_s6.smooth_until_qpc) {
        ++g_s6.smooth_bursts_triggered;
    }
    if (target > g_s6.smooth_until_qpc) {
        g_s6.smooth_until_qpc = target;
    }
}

static S6PaceDecision s6_eval_live_pace(int64_t now_qpc) noexcept {
    S6PaceInput in{};
    in.now_qpc       = now_qpc;
    in.window_active = s6_read_window_active();

    auto* const idler = *reinterpret_cast<const uint8_t* const*>(
        g_s6.exe_base + s6_render_rva::kInGameIdlerPtr);
    in.has_idler = (idler != nullptr);
    if (idler != nullptr) {
        in.exiting          = (idler[s6_render_rva::kIdlerExitingOff] != 0u);
        in.viewed_system_id = *reinterpret_cast<const int32_t*>(idler + s6_render_rva::kIdlerViewedSysOff);
        in.game_speed       = *reinterpret_cast<const int32_t*>(idler + s6_render_rva::kIdlerGameSpeedOff);
        in.game_paused      = idler[s6_render_rva::kIdlerGamePausedOff];
        std::memcpy(in.cam_vp,  idler + s6_render_rva::kIdlerCamVpOff,  sizeof(in.cam_vp));
        std::memcpy(in.cam_pos, idler + s6_render_rva::kIdlerCamPosOff, sizeof(in.cam_pos));
        g_s6.diag_last_viewed_sys = in.viewed_system_id;
        g_s6.diag_last_speed      = in.game_speed;
        g_s6.diag_last_paused     = in.game_paused;
    }

    if (in.window_active && in.has_idler && !in.exiting &&
        (g_s6.fast_hz >= 0 || g_s6.enable_smooth_interact) &&
        in.game_paused == 0u && in.game_speed >= 3) {
        in.user_input_active = s6_check_user_input_active();
        if (in.user_input_active) {
            ++g_s6.input_active_events;
        }
    }

    const bool prev_init = g_s6.pace_state.cam_initialized;
    const bool sys_diff  = prev_init && in.has_idler && (in.viewed_system_id != g_s6.pace_state.last_viewed_sys);
    const bool cam_diff  = prev_init && in.has_idler &&
        (s6_float_arr_changed(in.cam_vp,  g_s6.pace_state.last_vp,  16, 1e-3f) ||
         s6_float_arr_changed(in.cam_pos, g_s6.pace_state.last_pos,  3, 1e-2f));
    if (cam_diff) {
        ++g_s6.cam_change_events;
    }

    // Trigger smooth-interact burst ONLY on real user system-switch or focused camera zoom/pan
    // (never on plain 1-pixel cursor hover or Spacebar unpause; zero impact on hands-free benchmarks!).
    if (sys_diff) {
        s6_bump_smooth_interact(now_qpc, true);
    } else if (cam_diff && s6_is_window_focused_or_cursor_inside(nullptr)) {
        s6_bump_smooth_interact(now_qpc, false);
    }

    const bool was_paced_eligible = (now_qpc >= g_s6.pace_state.input_grace_until_qpc);
    const S6PaceDecision dec = s6_eval_pace_state(in, g_s6.pace_state);
    if (was_paced_eligible && dec.force_immediate) {
        ++g_s6.native_fps_restores;
    }
    return dec;
}

// ============================================================================
// Hook Detours & Trampoline Targets
// ============================================================================

// S6R1t1..t5: Bounded O(1) CGuiObject tree-mutator hooks (HUD root never mirrored -> zero HUD churn!)
void __fastcall detour_gui_obj_dtor(void* self) {
    if (self != nullptr && g_s6.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        s6_mirror_invalidate_node(g_s6.sibling_mirrors, self, false, true);
    }
    g_s6.orig_gui_dtor(self);
}

void __fastcall detour_gui_obj_unlink(void* self) {
    if (self != nullptr && g_s6.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        s6_mirror_invalidate_node(g_s6.sibling_mirrors, self, false, false);
    }
    g_s6.orig_gui_unlink(self);
}

void __fastcall detour_gui_obj_attach_back(void* self, void* parent) {
    if (g_s6.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        if (self != nullptr) {
            s6_mirror_invalidate_node(g_s6.sibling_mirrors, self, false, false);
        }
        if (parent != nullptr) {
            s6_mirror_invalidate_node(g_s6.sibling_mirrors, parent, true, false);
        }
    }
    g_s6.orig_gui_attach_back(self, parent);
}

void __fastcall detour_gui_obj_attach_front(void* self, void* parent) {
    if (g_s6.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        if (self != nullptr) {
            s6_mirror_invalidate_node(g_s6.sibling_mirrors, self, false, false);
        }
        if (parent != nullptr) {
            s6_mirror_invalidate_node(g_s6.sibling_mirrors, parent, true, false);
        }
    }
    g_s6.orig_gui_attach_frt(self, parent);
}

void __fastcall detour_gui_obj_insert_after(void* self, void* sibling) {
    if (g_s6.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        if (self != nullptr) {
            s6_mirror_invalidate_node(g_s6.sibling_mirrors, self, false, false);
        }
        if (sibling != nullptr) {
            s6_mirror_invalidate_node(g_s6.sibling_mirrors, sibling, false, false);
        }
    }
    g_s6.orig_gui_ins_after(self, sibling);
}

// S6R1 / S6R1v3: CGuiGraphics::CollectRenderObjects (0x01dcbca0)
void __fastcall detour_collect_render_objects(
    void*          gui_gfx,
    const float*   parent_mat,
    void*          first_node_p,
    const int32_t* clip_rect,
    void*          out_render,
    void*          out_hover,
    void*          out_extra)
{
    ++g_s6.gui_collect_calls;
    if (!first_node_p || !gui_gfx || !parent_mat) {
        return;
    }

    S6GuiCollectMetrics m{};
    s6_collect_render_objects_core(
        static_cast<uint8_t*>(gui_gfx),
        parent_mat,
        static_cast<uint8_t*>(first_node_p),
        clip_rect,
        out_render,
        out_hover,
        out_extra,
        g_s6.gui_cb,
        &m,
        g_s6.enable_gui_tree ? &g_s6.sibling_mirrors : nullptr);
    g_s6.gui_nodes_visited += m.nodes_visited;
    g_s6.gui_nodes_skipped += m.nodes_skipped;
    g_s6.gui_nodes_emitted += m.nodes_emitted;
}

// S6R2a: CMapIconManager::CullIcons (0x0177b450)
void __fastcall detour_cull_icons(void* mgr) {
    ++g_s6.cull_icons_calls;
    if (!mgr) return;

    if (*reinterpret_cast<const uint8_t*>(
            g_s6.exe_base + s6_render_rva::kCullIconsDebugFlag) != 0u) {
        g_s6.orig_cull_icons(mgr);
        return;
    }

    auto* const m = static_cast<uint8_t*>(mgr);
    const int32_t count = *reinterpret_cast<const int32_t*>(m + 0x4cu);
    if (count <= 0) return;

    auto* const* const icons = *reinterpret_cast<uint8_t* const* const*>(m + 0x40u);
    if (!icons) return;

    S6CullIconsMetrics met{};
    s6_cull_icons_core(icons, count, g_s6.cull_scratch, g_s6.cull_cb, &met);
    g_s6.cull_icons_scanned     += met.icons_scanned;
    g_s6.cull_gal_skipped       += met.gal_icons_skipped;
    g_s6.cull_clusters_applied  += met.clusters_applied;
    g_s6.cull_singletons_elided += met.singletons_elided;
}

// S6R2b: CMapIconManager::Update (0x0177ab50)
void __fastcall detour_map_icon_mgr_update(void* mgr) {
    ++g_s6.icon_mgr_calls;
    const int64_t now = s6_qpc_now();
    const S6PaceDecision dec = s6_eval_live_pace(now);

    if (dec.is_minimized) {
        ++g_s6.icon_mgr_min_skipped;
        return;
    }

    if (g_s6.fast_hz >= 0 && dec.should_pace_ff) {
        if (g_s6.fast_hz == 0 ||
            (now - g_s6.pace_state.last_rendered_qpc) < g_s6.pace_interval_qpc) {
            ++g_s6.icon_mgr_ff_skipped;
            return;
        }
    }

    g_s6.orig_map_icon_update(mgr);
    g_s6.pace_state.last_icon_update_qpc = s6_qpc_now();
}

// S6R6a: CMapIconManager::UpdateGalacticObjIcons (0x0177dc10)
void __fastcall detour_update_gal_obj_icons(void* mgr) {
    ++g_s6.gal_icons_calls;
    if (mgr != nullptr) {
        auto* const idler = *reinterpret_cast<const uint8_t* const*>(
            g_s6.exe_base + s6_render_rva::kInGameIdlerPtr);
        if (idler != nullptr) {
            const int32_t viewed_sys = *reinterpret_cast<const int32_t*>(
                idler + s6_render_rva::kIdlerViewedSysOff);
            const int32_t gal_count = *reinterpret_cast<const int32_t*>(
                static_cast<const uint8_t*>(mgr) + 0xf4u);
            if (viewed_sys != -1 && gal_count == 0) {
                ++g_s6.gal_icons_sysview_skip;
                return;
            }
        }
    }
    g_s6.orig_update_gal_ic(mgr);
}

// S6R6b+c: UpdateIconArray<CGalacticObjectMapIcon> (0x0177fce0)
void __fastcall detour_update_gal_icon_array(void* gal_icons_p, void* pool_p, void* all_icons_p) {
    if (!gal_icons_p || !pool_p || !all_icons_p) {
        g_s6.orig_update_gal_arr(gal_icons_p, pool_p, all_icons_p);
        return;
    }

    auto* const gal_arr  = static_cast<uint8_t*>(gal_icons_p);
    auto* const pool_arr = static_cast<uint8_t*>(pool_p);
    auto* const all_arr  = static_cast<uint8_t*>(all_icons_p);
    auto* const mgr      = gal_arr - 0xe0u;

    // Sanity check: must be CMapIconManager::gal_icons (+0xe0), pool (+0xf8), all_icons (+0x38)
    if (pool_arr != mgr + 0xf8u || all_arr != mgr + 0x38u) {
        g_s6.orig_update_gal_arr(gal_icons_p, pool_p, all_icons_p);
        return;
    }

    auto* const idler = *reinterpret_cast<const uint8_t* const*>(
        g_s6.exe_base + s6_render_rva::kInGameIdlerPtr);
    const int32_t viewed_sys = idler
        ? *reinterpret_cast<const int32_t*>(idler + s6_render_rva::kIdlerViewedSysOff)
        : -1;

    int32_t gal_count = *reinterpret_cast<int32_t*>(gal_arr + 0x14u);
    auto**  gal_data  = *reinterpret_cast<void***>(gal_arr + 0x08u);

    // Phase 1A: Solar-System Entry fast bulk prune (kills O(N^2) ~12.5M-op freeze -> O(N) ~15us!)
    if (viewed_sys != -1) {
        if (gal_count > 0 && gal_data != nullptr) {
            for (int32_t i = gal_count - 1; i >= 0; --i) {
                void* icon = gal_data[i];
                if (!icon) continue;
                auto* const vt = *reinterpret_cast<uintptr_t**>(icon);
                using HideFn = void(__fastcall*)(void*);
                reinterpret_cast<HideFn>(vt[0x58 / 8])(icon);
                const int32_t psz = *reinterpret_cast<const int32_t*>(pool_arr + 0x14u);
                g_s6.fn_carray_insert_at(pool_p, psz, &icon);
            }
            *reinterpret_cast<int32_t*>(gal_arr + 0x14u) = 0;

            const int32_t all_cnt = *reinterpret_cast<int32_t*>(all_arr + 0x14u);
            auto** const all_data = *reinterpret_cast<void***>(all_arr + 0x08u);
            if (all_cnt > 0 && all_data != nullptr) {
                const int32_t new_cnt = s6_compact_ptrs_by_vtable(
                    all_data, all_cnt, g_s6.exe_base + s6_render_rva::kGalObjMapIconVtable);
                *reinterpret_cast<int32_t*>(all_arr + 0x14u) = new_cnt;
            }
            ++g_s6.gal_arr_sys_bulk_prunes;
        }
        return;
    }

    // Phase 1B: Galaxy View prune (O(N) batch compaction of all_icons when >= 2 icons removed)
    if (gal_count > 0 && gal_data != nullptr) {
        g_s6.gal_removed_scratch.clear();
        for (int32_t i = gal_count - 1; i >= 0; --i) {
            void* icon = gal_data[i];
            if (!icon) continue;
            auto* const vt = *reinterpret_cast<uintptr_t**>(icon);
            using ShouldRemoveFn = uint8_t(__fastcall*)(void*);
            if (reinterpret_cast<ShouldRemoveFn>(vt[0x20 / 8])(icon) != 0u) {
                using HideFn = void(__fastcall*)(void*);
                reinterpret_cast<HideFn>(vt[0x58 / 8])(icon);
                const int32_t psz = *reinterpret_cast<const int32_t*>(pool_arr + 0x14u);
                g_s6.fn_carray_insert_at(pool_p, psz, &icon);
                g_s6.gal_removed_scratch.push_back(icon);
                // Swap-remove from gal_icons (exact match to 0x0177fdd0..0x0177fdea)
                gal_data[i] = gal_data[gal_count - 1];
                --gal_count;
                *reinterpret_cast<int32_t*>(gal_arr + 0x14u) = gal_count;
            }
        }

        if (!g_s6.gal_removed_scratch.empty()) {
            const int32_t all_cnt = *reinterpret_cast<int32_t*>(all_arr + 0x14u);
            auto** const all_data = *reinterpret_cast<void***>(all_arr + 0x08u);
            if (all_cnt > 0 && all_data != nullptr) {
                if (g_s6.gal_removed_scratch.size() > 1u) {
                    std::sort(g_s6.gal_removed_scratch.begin(), g_s6.gal_removed_scratch.end());
                }
                const int32_t new_cnt = s6_compact_ptrs_by_sorted_set(
                    all_data,
                    all_cnt,
                    g_s6.gal_removed_scratch.data(),
                    g_s6.gal_removed_scratch.size());
                *reinterpret_cast<int32_t*>(all_arr + 0x14u) = new_cnt;
            }
        }
    }

    if (gal_count <= 0 || gal_data == nullptr) {
        return;
    }

    // Phase 2: Off-screen viewport gating for parallel vfn+0x10 (0x01797ab0) & serial vfn+0x18 (0x01797b30)
    const bool grid_active = (*reinterpret_cast<const int32_t*>(mgr + 0x274u) != 0);
    g_s6.gal_active_scratch.clear();
    if (g_s6.gal_active_scratch.capacity() < static_cast<size_t>(gal_count)) {
        g_s6.gal_active_scratch.reserve(static_cast<size_t>(gal_count));
    }

    uint64_t offscreen_cnt = 0;
    for (int32_t i = 0; i < gal_count; ++i) {
        auto* const icon = static_cast<uint8_t*>(gal_data[i]);
        if (!icon) continue;
        const auto* pos = reinterpret_cast<const float*>(icon + 0x58u);
        const bool pos_uninit = (pos[0] == 0.0f && pos[1] == 0.0f && pos[2] == 0.0f);
        if (!grid_active || pos_uninit || g_s6.fn_is_pos_on_screen(mgr, pos) != 0u) {
            g_s6.gal_active_scratch.push_back(icon);
        } else {
            // Mark force_full_update so frame 1 back on-screen updates immediately!
            icon[0x93bu] = 1u;
            ++offscreen_cnt;
        }
    }

    g_s6.gal_arr_offscreen_skip += offscreen_cnt;
    const int32_t active_cnt = static_cast<int32_t>(g_s6.gal_active_scratch.size());
    g_s6.gal_arr_onscreen_run += static_cast<uint64_t>(active_cnt);
    if (active_cnt <= 0) {
        return;
    }

    // Run engine's own parallel vfn+0x10 (0x01782280) ONLY on the compact on-screen array!
    struct TempPdxArray {
        uint64_t vtable_pad;
        void**   data;
        int32_t  cap;
        int32_t  size;
    };
    TempPdxArray temp_arr{};
    temp_arr.vtable_pad = *reinterpret_cast<const uint64_t*>(gal_arr);
    temp_arr.data       = g_s6.gal_active_scratch.data();
    temp_arr.cap        = active_cnt;
    temp_arr.size       = active_cnt;

    struct PdxPForDesc {
        void*   task_pool;
        int64_t one;
        int32_t count;
        int32_t num_threads;
        int32_t grain;
        int32_t prio;
    };
    void* const pdx_pool = *reinterpret_cast<void* const*>(
        g_s6.exe_base + s6_render_rva::kPdxTaskPoolPtr);
    const int32_t num_thr = pdx_pool
        ? (*reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(pdx_pool) + 0x6c8u) + 1)
        : 1;
    const int32_t per_thr = (num_thr > 0) ? (active_cnt / num_thr) : active_cnt;
    const int32_t grain   = (per_thr / 3 > 1) ? (per_thr / 3) : 1;

    PdxPForDesc desc{ pdx_pool, 1LL, active_cnt, num_thr, grain, 1 };
    void* p_temp = &temp_arr;
    g_s6.fn_gal_icon_pfor(&desc, &p_temp, pdx_pool);

    // Run serial vfn+0x18 (0x01797b30) ONLY on the compact on-screen icons with byte[+0x8c] != 0
    for (int32_t i = 0; i < active_cnt; ++i) {
        auto* const icon = static_cast<uint8_t*>(g_s6.gal_active_scratch[static_cast<size_t>(i)]);
        if (icon[0x8cu] != 0u) {
            auto* const vt = *reinterpret_cast<uintptr_t**>(icon);
            using UpdateMainFn = void(__fastcall*)(void*);
            reinterpret_cast<UpdateMainFn>(vt[0x18 / 8])(icon);
        }
    }
}

// S6R3a: CGui::HandleInput (0x01dcf320) — instant event-driven wake + minimized/MidTick skip
void __fastcall detour_gui_handle_input(void* gui, void* mouse, void* arg3, void* events) {
    ++g_s6.handle_input_calls;
    const int32_t evt_count = events
        ? *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(events) + 0x18u)
        : 0;

    // ANY queued input event delivered to Stellaris (incl. WM_MOUSEWHEEL, clicks, keys!)
    // immediately restores full native FPS on Frame 0!
    if (evt_count > 0) {
        const int64_t now = s6_qpc_now();
        g_s6.pace_state.input_grace_until_qpc = now + g_s6.pace_state.grace_qpc;
        g_s6.pregate_cache_tsc                = 0u;
        g_s6.pregate_cached_allow             = true;
        ++g_s6.handle_input_evt_wakes;
    } else if (gui != nullptr) {
        auto* const g = static_cast<uint8_t*>(gui);
        const bool minimized = !s6_read_window_active();
        if (minimized) {
            *reinterpret_cast<uint64_t*>(g + 0x180u) = 0u;
            *reinterpret_cast<uint32_t*>(g + 0x19cu) = 0u;
            g[0x1f0] = 0u;
            g[0x238] = 0u;
            ++g_s6.handle_input_min_skip;
            return;
        }

        // Preserve m_pTopHoveredElement (+0x180), m_HoveredElements.m_nSize (+0x19c), and
        // m_pFocusedElement (+0x1f8) on visible windows so active hover tooltips & edit boxes
        // never strobe/flicker on MidTickRender or fast-forward paced frames (Issue #3).
        const bool has_hover_or_focus =
            (*reinterpret_cast<const uint64_t*>(g + 0x180u) != 0u) ||
            (*reinterpret_cast<const uint32_t*>(g + 0x19cu) != 0u) ||
            (*reinterpret_cast<const uint64_t*>(g + 0x1f8u) != 0u);

        if (g_s6.in_midtick_frame) {
            if (!has_hover_or_focus) {
                g[0x1f0] = 0u;
                g[0x238] = 0u;
                ++g_s6.handle_input_mid_skip;
                return;
            }
        } else if (g_s6.enable_render_pace && g_s6.fast_hz >= 0) {
            const int64_t now = s6_qpc_now();
            const S6PaceDecision dec = s6_eval_live_pace(now);
            if (dec.should_pace_ff &&
                (g_s6.fast_hz == 0 ||
                 (now - g_s6.pace_state.last_rendered_qpc) < g_s6.pace_interval_qpc)) {
                g[0x1f0] = 0u;
                g[0x238] = 0u;
                ++g_s6.handle_input_ff_skip;
                return;
            }
        }
    }
    g_s6.orig_gui_handle_in(gui, mouse, arg3, events);
}

// S6R3b-v2: Mid-function replacement of CGui::HandleInput widget scan loop (0x01dcf98e..0x01dcf9fb)
extern "C" void* __fastcall s6_gui_update_elements_entry(void* gui_self, void* mouse) {
    ++g_s6.gui_loop_calls;
    if (!gui_self) return nullptr;
    auto* const self = static_cast<const uint8_t*>(gui_self);
    auto* const* const elems = *reinterpret_cast<uint8_t* const* const*>(self + 0x168u);
    const int32_t count = *reinterpret_cast<const int32_t*>(self + 0x174u);
    if (!elems || count <= 0) return nullptr;

    uint64_t scanned = 0, dev38 = 0, devd0 = 0;
    void* focus = nullptr;

    if (count >= 4096 && g_s6.pool.total_threads() > 1u) {
        const uint32_t nw = g_s6.pool.total_threads();
        S6GuiFilterJob job{ elems, count, g_s6.filter_buckets };
        g_s6.pool.run_parallel(&s6_gui_filter_worker, &job, nw);
        ++g_s6.gui_loop_par_calls;

        focus = s6_gui_update_elements_filtered_core(
            elems,
            count,
            g_s6.filter_buckets,
            nw,
            mouse,
            g_s6.exe_base + s6_render_rva::kGuiRetVoid,
            g_s6.exe_base + s6_render_rva::kGuiRetFalse,
            &scanned,
            &dev38,
            &devd0);
    } else {
        focus = s6_gui_update_elements_core(
            elems,
            count,
            mouse,
            g_s6.exe_base + s6_render_rva::kGuiRetVoid,
            g_s6.exe_base + s6_render_rva::kGuiRetFalse,
            &scanned,
            &dev38,
            &devd0);
    }

    g_s6.gui_loop_scanned    += scanned;
    g_s6.gui_loop_devirt_v38 += dev38;
    g_s6.gui_loop_devirt_vd0 += devd0;
    return focus;
}

// S6R4: Cached USER32.dll!GetDoubleClickTime IAT replacement
static uint32_t s6_query_orig_dblclick() {
    return g_s6.orig_get_dblclick ? static_cast<uint32_t>(g_s6.orig_get_dblclick()) : 500u;
}

UINT WINAPI detour_get_double_click_time() {
    g_s6.dblclick_calls.fetch_add(1u, std::memory_order_relaxed);
    const uint64_t now_ms = GetTickCount64();
    const bool was_init = g_s6.dblclick_cache.initialized;
    const uint64_t prev_ts = g_s6.dblclick_cache.last_refresh_ms;
    const uint32_t res = s6_cached_dblclick_eval(now_ms, 5000u, g_s6.dblclick_cache, &s6_query_orig_dblclick);
    if (!was_init || g_s6.dblclick_cache.last_refresh_ms != prev_ts) {
        g_s6.dblclick_refreshes.fetch_add(1u, std::memory_order_relaxed);
    }
    return static_cast<UINT>(res);
}

// S6R5a: CApplication::UpdateOneFrame (0x01c0e8c0) — ONLY pace genuine in-game mid-tick calls
void __fastcall detour_app_update_one_frame(void* app, uint8_t b_outer_loop) {
    const bool in_midtick = (b_outer_loop == 0u) && s6_is_true_midtick_render();

    if (in_midtick) {
        ++g_s6.midtick_frames_seen;
        const int64_t now = s6_qpc_now();
        const S6PaceDecision dec = s6_eval_live_pace(now);
        if (dec.is_minimized) {
            ++g_s6.midtick_min_skipped;
            return;
        }
        if (g_s6.fast_hz >= 0 && dec.should_pace_ff) {
            if (g_s6.fast_hz == 0 ||
                (now - g_s6.pace_state.last_rendered_qpc) < g_s6.pace_interval_qpc) {
                ++g_s6.midtick_ff_skipped;
                return;
            }
        }
    }

    const bool prev_mid = g_s6.in_midtick_frame;
    if (in_midtick) {
        g_s6.in_midtick_frame = true;
    }
    g_s6.orig_update_frame(app, b_outer_loop);
    g_s6.in_midtick_frame = prev_mid;
}

// S6R5b: CInGameIdler::Render (0x00a3b140) — preserves CGameIdler::Render (0x003d0e00) alt-tab recovery!
// Never starves CInGameIdler::Render indefinitely: enforces a periodic D3D11/Gfx drain floor
// (4 Hz minimized, 2 Hz when fast_hz==0) so GfxNewFrame & D3D11 flush queued updates and
// prevent unbounded GPU/staging memory growth during long minimized or fast-forward runs.
void __fastcall detour_ingame_idler_render(void* idler, uint8_t b_allow_throttle) {
    ++g_s6.outer_renders_seen;
    const int64_t now = s6_qpc_now();
    const S6PaceDecision dec = s6_eval_live_pace(now);

    bool is_min_skip = false;
    if (s6_should_skip_outer_render(
            dec,
            now,
            g_s6.pace_state.last_rendered_qpc,
            g_s6.fast_hz,
            g_s6.pace_interval_qpc,
            g_s6.min_drain_interval_qpc,
            g_s6.ff_drain_interval_qpc,
            &is_min_skip)) {
        if (is_min_skip) {
            ++g_s6.outer_min_skipped;
        } else {
            ++g_s6.outer_ff_skipped;
        }
        return;
    }

    if (dec.is_minimized) {
        ++g_s6.outer_min_drains;
    }

    const bool prev_outer = g_s6.in_outer_render;
    g_s6.in_outer_render  = true;
    // Bypass CInGameIdler::Render's internal 0x00a44970 (S5A7) throttle on scheduled drain
    // frames so neither S5A7's 1ms RDTSC gate nor S6's mid-tick pre-gate can abort the drain.
    const uint8_t eff_throttle =
        (dec.is_minimized || (g_s6.fast_hz == 0 && dec.should_pace_ff)) ? 0u : b_allow_throttle;
    g_s6.orig_ingame_render(idler, eff_throttle);
    g_s6.in_outer_render  = prev_outer;
    g_s6.pace_state.last_rendered_qpc = s6_qpc_now();
    ++g_s6.rendered_since_tick;
}

// S6R7: CInGameIdler::UpdateTickSpeed (0x00a44a00) — smooth interactive zoom/pan/system-entry budget
uint8_t __fastcall detour_update_tick_speed(void* idler_p, float dt) {
    if (g_s6.enable_smooth_interact && idler_p != nullptr) {
        const int64_t now = s6_qpc_now();
        if (now < g_s6.smooth_until_qpc) {
            auto* const idler = static_cast<const uint8_t*>(idler_p);
            auto* const gs = *reinterpret_cast<const uint8_t* const*>(
                g_s6.exe_base + s6_render_rva::kGameStatePtr);
            const int32_t num_players = gs ? *reinterpret_cast<const int32_t*>(gs + 0x24u) : 1;

            S6SmoothTickInput st{};
            st.now_qpc             = now;
            st.smooth_until_qpc    = g_s6.smooth_until_qpc;
            st.last_tick_qpc       = g_s6.last_tick_qpc;
            st.min_tick_interval   = g_s6.smooth_tick_interval;
            st.rendered_since_tick = g_s6.rendered_since_tick;
            st.is_single_player    = (num_players <= 1);
            st.window_active       = s6_read_window_active();
            st.game_paused         = idler[s6_render_rva::kIdlerGamePausedOff];
            st.game_speed          = *reinterpret_cast<const int32_t*>(idler + s6_render_rva::kIdlerGameSpeedOff);
            st.in_midtick          = idler[s6_render_rva::kIdlerInMidTickOff];

            if (s6_should_defer_tick_for_smooth_interact(st)) {
                ++g_s6.smooth_ticks_deferred;
                return 0u;
            }
        }
    }

    const uint8_t ran = g_s6.orig_update_tick_spd(idler_p, dt);
    if (ran != 0u) {
        g_s6.last_tick_qpc       = s6_qpc_now();
        g_s6.rendered_since_tick = 0u;
    }
    return ran;
}

static bool s6_install_gui_loop_patch(uintptr_t exe_base) {
    const uintptr_t patch_site  = exe_base + s6_render_rva::kGuiHandleInputLoop;
    const uintptr_t resume_addr = exe_base + s6_render_rva::kGuiHandleInputResume;

    void* const stub_mem = mts_alloc_near_exec(patch_site, 64);
    if (!stub_mem) {
        return false;
    }

    auto* const stub = static_cast<uint8_t*>(stub_mem);
    size_t pos = 0;

    // mov rcx, rsi              (48 89 F1)
    stub[pos++] = 0x48; stub[pos++] = 0x89; stub[pos++] = 0xF1;
    // mov rdx, [rbp + 0x68]     (48 8B 55 68)
    stub[pos++] = 0x48; stub[pos++] = 0x8B; stub[pos++] = 0x55; stub[pos++] = 0x68;
    // sub rsp, 0x20             (48 83 EC 20)
    stub[pos++] = 0x48; stub[pos++] = 0x83; stub[pos++] = 0xEC; stub[pos++] = 0x20;
    // mov rax, imm64            (48 B8 <addr>)
    const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(&s6_gui_update_elements_entry);
    stub[pos++] = 0x48; stub[pos++] = 0xB8;
    std::memcpy(stub + pos, &fn_addr, 8); pos += 8;
    // call rax                  (FF D0)
    stub[pos++] = 0xFF; stub[pos++] = 0xD0;
    // add rsp, 0x20             (48 83 C4 20)
    stub[pos++] = 0x48; stub[pos++] = 0x83; stub[pos++] = 0xC4; stub[pos++] = 0x20;
    // mov r12, rax              (49 89 C4)
    stub[pos++] = 0x49; stub[pos++] = 0x89; stub[pos++] = 0xC4;
    // jmp [rip+0]; dq resume    (FF 25 00 00 00 00 <resume_addr>)
    stub[pos++] = 0xFF; stub[pos++] = 0x25;
    uint32_t zero = 0u;
    std::memcpy(stub + pos, &zero, 4);        pos += 4;
    std::memcpy(stub + pos, &resume_addr, 8); pos += 8;

    FlushInstructionCache(GetCurrentProcess(), stub_mem, pos);

    const int64_t rel64 =
        static_cast<int64_t>(reinterpret_cast<uintptr_t>(stub_mem)) -
        static_cast<int64_t>(patch_site + 5u);
    if (rel64 < -0x7FFFFFFFLL || rel64 > 0x7FFFFFFFLL) {
        return false;
    }

    uint8_t patch[14];
    std::memset(patch, 0x90, sizeof(patch));
    patch[0] = 0xE9;
    const int32_t rel32 = static_cast<int32_t>(rel64);
    std::memcpy(patch + 1, &rel32, 4);

    if (!mts_apply_code_patch(
            "S6R3b_GuiHandleInputLoop",
            exe_base + s6_render_rva::kGuiHandleInputLoop,
            s6_render_rva::kSigGuiHandleInputLoop,
            patch,
            sizeof(patch))) {
        return false;
    }

    g_s6.gui_loop_stub    = stub_mem;
    g_s6.gui_loop_patched = true;
    return true;
}

static bool s6_install_dblclick_iat_hook(uintptr_t exe_base) {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) {
        u32 = LoadLibraryW(L"user32.dll");
    }
    if (!u32) return false;

    const auto expected_fn = reinterpret_cast<GetDoubleClickTimeFn>(
        GetProcAddress(u32, "GetDoubleClickTime"));
    if (!expected_fn) return false;

    const uintptr_t slot_addr = exe_base + s6_render_rva::kIatGetDoubleClickTime;
    auto* const slot = reinterpret_cast<GetDoubleClickTimeFn*>(slot_addr);
    if (*slot != expected_fn) {
        return false;
    }

    DWORD old_prot = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
        return false;
    }
    g_s6.orig_get_dblclick    = expected_fn;
    g_s6.iat_dblclick_addr    = slot_addr;
    *slot                     = &detour_get_double_click_time;
    DWORD dummy = 0;
    VirtualProtect(slot, sizeof(void*), old_prot, &dummy);
    g_s6.iat_dblclick_patched = true;
    return true;
}

static void s6_restore_dblclick_iat_hook() {
    if (!g_s6.iat_dblclick_patched || !g_s6.iat_dblclick_addr || !g_s6.orig_get_dblclick) {
        return;
    }
    auto* const slot = reinterpret_cast<GetDoubleClickTimeFn*>(g_s6.iat_dblclick_addr);
    DWORD old_prot = 0;
    if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
        *slot = g_s6.orig_get_dblclick;
        DWORD dummy = 0;
        VirtualProtect(slot, sizeof(void*), old_prot, &dummy);
    }
    g_s6.iat_dblclick_patched = false;
}

} // namespace

// ============================================================================
// Zero-Hook Mid-Tick Render Pre-Gate Callback
// ============================================================================

bool s6_should_allow_midtick_render() noexcept {
    if (!g_s6.enabled || !g_s6.enable_render_pace || g_s6.in_outer_render) {
        return true;
    }
    // 0.5 ms RDTSC fast-path: ShouldRenderMidTick (0x002e8390) is polled ~50,000x/day inside
    // tight simulation loops; caching negative decisions avoids 2M+ QPC & syscall polls!
    const uint64_t tsc = __rdtsc();
    if (!g_s6.pregate_cached_allow &&
        g_s6.pregate_cache_tsc != 0u &&
        (tsc - g_s6.pregate_cache_tsc) < g_s6.pregate_ttl_tsc) {
        ++g_s6.midtick_pregate_skips;
        return false;
    }
    g_s6.pregate_cache_tsc = tsc;

    const int64_t now = s6_qpc_now();
    const S6PaceDecision dec = s6_eval_live_pace(now);
    if (dec.is_minimized) {
        g_s6.pregate_cached_allow = false;
        ++g_s6.midtick_pregate_skips;
        return false;
    }
    if (g_s6.fast_hz >= 0 && dec.should_pace_ff) {
        if (g_s6.fast_hz == 0 ||
            (now - g_s6.pace_state.last_rendered_qpc) < g_s6.pace_interval_qpc) {
            g_s6.pregate_cached_allow = false;
            ++g_s6.midtick_pregate_skips;
            return false;
        }
    }
    g_s6.pregate_cached_allow = true;
    return true;
}

// Pure core functions live in kernels/s6_render_kernel.inl above


// ============================================================================
// Module Lifecycle (init / shutdown / JSON)
// ============================================================================

OptModuleResult init_opt_s6_render(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s6_render";

    const bool master  = mts_env_bool(L"MTS_OPT_S6_RENDER", false);
    const int32_t fast_hz = mts_env_int(L"MTS_RENDER_FAST_HZ", -1);
    if (!master && fast_hz < 0) {
        res.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (set MTS_OPT_S6_RENDER=1)");
        return res;
    }

    g_s6.exe_base = ctx.exe_base;
    g_s6.log_fn   = ctx.log_fn;
    g_s6.enabled  = true;

    g_s6.enable_gui_collect     = mts_env_bool(L"MTS_OPT_S6_RENDER_GUI",       master);
    g_s6.enable_gui_tree        = mts_env_bool(L"MTS_OPT_S6_RENDER_GUITREE",   g_s6.enable_gui_collect);
    g_s6.enable_cull_icons      = mts_env_bool(L"MTS_OPT_S6_RENDER_CULLICONS", master);
    g_s6.enable_map_icon_mgr    = mts_env_bool(L"MTS_OPT_S6_RENDER_MAPICONS",  master);
    g_s6.enable_gal_icons       = mts_env_bool(L"MTS_OPT_S6_RENDER_GALICONS",  master);
    g_s6.enable_input_fast      = mts_env_bool(L"MTS_OPT_S6_RENDER_INPUT",     master);
    g_s6.enable_dblclick_cache  = mts_env_bool(L"MTS_OPT_S6_RENDER_DBLCLICK",  master);
    g_s6.enable_render_pace     = mts_env_bool(L"MTS_OPT_S6_RENDER_PACE",      master || fast_hz >= 0);
    g_s6.enable_smooth_interact = mts_env_bool(L"MTS_RENDER_SMOOTH_INTERACT",  master);

    g_s6.fast_hz        = (fast_hz > 240) ? 240 : fast_hz;
    g_s6.grace_ms       = mts_env_int(L"MTS_RENDER_INPUT_GRACE_MS", 500);
    g_s6.smooth_ms      = mts_env_int(L"MTS_SMOOTH_INTERACT_MS", 400);
    g_s6.smooth_tick_ms = mts_env_int(L"MTS_SMOOTH_INTERACT_TICK_MS", 16);
    if (g_s6.grace_ms < 0)        g_s6.grace_ms = 0;
    if (g_s6.grace_ms > 2000)     g_s6.grace_ms = 2000;
    if (g_s6.smooth_ms < 0)       g_s6.smooth_ms = 0;
    if (g_s6.smooth_ms > 2000)    g_s6.smooth_ms = 2000;
    if (g_s6.smooth_tick_ms < 10) g_s6.smooth_tick_ms = 10;
    if (g_s6.smooth_tick_ms > 250) g_s6.smooth_tick_ms = 250;

    uint32_t default_thr = (ctx.physical_cores >= 8u) ? 8u : ((ctx.physical_cores >= 4u) ? 4u : 2u);
    int32_t cfg_thr = mts_env_int(L"MTS_OPT_S6_RENDER_THREADS", static_cast<int>(default_thr));
    if (cfg_thr < 1)  cfg_thr = 1;
    if (cfg_thr > 12) cfg_thr = 12;
    const uint64_t s6_pin_mask =
        (ctx.is_asymmetric_vcache && mts_env_bool(L"MTS_OPT_AFFINITY", false))
            ? ctx.vcache_ccd_mask
            : 0ULL;
    g_s6.pool.configure(static_cast<uint32_t>(cfg_thr), s6_pin_mask, ctx.is_amd_cpu);
    g_s6.sibling_mirrors.prescan_dispatch         = &s6_live_prescan_dispatch;
    g_s6.sibling_mirrors.subtree_prescan_dispatch = &s6_live_subtree_prescan_dispatch;
    g_s6.sibling_mirrors.prescan_user_ctx         = nullptr;

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_s6.qpc_freq               = (freq.QuadPart > 0) ? freq.QuadPart : 10000000LL;
    g_s6.min_drain_interval_qpc = g_s6.qpc_freq / 4LL; // 250 ms (4 Hz) minimized GPU/D3D11 drain floor
    g_s6.ff_drain_interval_qpc  = g_s6.qpc_freq / 2LL; // 500 ms (2 Hz) fast_hz==0 GPU/D3D11 drain floor
    g_s6.pace_state.grace_qpc   = (g_s6.qpc_freq * g_s6.grace_ms) / 1000LL;
    g_s6.smooth_window_qpc     = (g_s6.qpc_freq * g_s6.smooth_ms) / 1000LL;
    g_s6.smooth_sys_window_qpc = (g_s6.qpc_freq * (g_s6.smooth_ms + 150)) / 1000LL;
    g_s6.smooth_tick_interval  = (g_s6.qpc_freq * g_s6.smooth_tick_ms) / 1000LL;
    if (g_s6.fast_hz > 0) {
        g_s6.pace_interval_qpc = g_s6.qpc_freq / g_s6.fast_hz;
        g_s6.icon_interval_qpc = g_s6.pace_interval_qpc;
    } else {
        g_s6.pace_interval_qpc = 0;
        g_s6.icon_interval_qpc = 0;
    }

    // Bind engine helper addresses
    g_s6.fn_carray_push_back       = reinterpret_cast<CArrayPushBackFn>(ctx.exe_base + s6_render_rva::kCArrayPushBack);
    g_s6.fn_carray_insert_at       = reinterpret_cast<CArrayInsertAtFn>(ctx.exe_base + s6_render_rva::kCArrayInsertAt);
    g_s6.fn_is_pos_on_screen       = reinterpret_cast<IsPosOnScreenGridFn>(ctx.exe_base + s6_render_rva::kIsPosOnScreenGrid);
    g_s6.fn_gal_icon_pfor          = reinterpret_cast<GalIconParallelForFn>(ctx.exe_base + s6_render_rva::kGalIconParallelFor);

    g_s6.gui_cb.fn_is_visible      = ctx.exe_base + s6_render_rva::kGuiObjIsVisible;
    g_s6.gui_cb.fn_children_vis    = ctx.exe_base + s6_render_rva::kGuiObjChildrenVis;
    g_s6.gui_cb.fn_ret_true        = ctx.exe_base + s6_render_rva::kGuiRetTrue;
    g_s6.gui_cb.fn_ret_false       = ctx.exe_base + s6_render_rva::kGuiRetFalse;
    g_s6.gui_cb.fn_ret_zero32      = ctx.exe_base + s6_render_rva::kGuiRetZero32;
    g_s6.gui_cb.fn_should_render_p = ctx.exe_base + s6_render_rva::kGuiShouldRenderPtr;
    g_s6.gui_cb.visible_counter    = reinterpret_cast<uint32_t*>(ctx.exe_base + s6_render_rva::kGuiVisibleCounter);
    g_s6.gui_cb.hit_const_a        = reinterpret_cast<const void*>(ctx.exe_base + s6_render_rva::kGuiHitConstA);
    g_s6.gui_cb.hit_const_b        = reinterpret_cast<const void*>(ctx.exe_base + s6_render_rva::kGuiHitConstB);
    g_s6.gui_cb.push_back_slow     = reinterpret_cast<void(__fastcall*)(void*, void**)>(
                                         ctx.exe_base + s6_render_rva::kCArrayPushBack);

    g_s6.cull_cb.fn_should_cull_fast = ctx.exe_base + s6_render_rva::kMapIconShouldCull;
    g_s6.cull_cb.fn_gal_group_fast   = ctx.exe_base + s6_render_rva::kGalObjGetCullGroup;
    g_s6.cull_cb.apply_cluster       = reinterpret_cast<void(__fastcall*)(S6IconCluster*)>(
                                           ctx.exe_base + s6_render_rva::kCullIconsApply);

    uint32_t ok   = 0;
    uint32_t fail = 0;

    // S6R1: CGuiGraphics::CollectRenderObjects
    if (g_s6.enable_gui_collect) {
        if (mts_install_detour(
                "S6R1_CollectRenderObjects",
                ctx.exe_base + s6_render_rva::kCollectRenderObjects,
                reinterpret_cast<void*>(&detour_collect_render_objects),
                reinterpret_cast<void**>(&g_s6.orig_collect_render),
                s6_render_rva::kSigCollectRenderObjects,
                sizeof(s6_render_rva::kSigCollectRenderObjects))) {
            ++ok;
        } else {
            g_s6.enable_gui_collect = false;
            g_s6.enable_gui_tree    = false;
            ++fail;
        }
    }

    // S6R1v2: 5 O(1) CGuiObject tree mutator hooks (all 5 required for Flat DFS snapshot soundness)
    if (g_s6.enable_gui_tree) {
        uint32_t tree_ok = 0u;
        if (mts_install_detour(
                "S6R1t1_GuiObjDtor",
                ctx.exe_base + s6_render_rva::kGuiObjDtor,
                reinterpret_cast<void*>(&detour_gui_obj_dtor),
                reinterpret_cast<void**>(&g_s6.orig_gui_dtor),
                s6_render_rva::kSigGuiObjDtor,
                sizeof(s6_render_rva::kSigGuiObjDtor))) { ++tree_ok; ++ok; } else { ++fail; }

        if (mts_install_detour(
                "S6R1t2_GuiObjUnlink",
                ctx.exe_base + s6_render_rva::kGuiObjUnlink,
                reinterpret_cast<void*>(&detour_gui_obj_unlink),
                reinterpret_cast<void**>(&g_s6.orig_gui_unlink),
                s6_render_rva::kSigGuiObjUnlink,
                sizeof(s6_render_rva::kSigGuiObjUnlink))) { ++tree_ok; ++ok; } else { ++fail; }

        if (mts_install_detour(
                "S6R1t3_GuiObjAttachBack",
                ctx.exe_base + s6_render_rva::kGuiObjAttachBack,
                reinterpret_cast<void*>(&detour_gui_obj_attach_back),
                reinterpret_cast<void**>(&g_s6.orig_gui_attach_back),
                s6_render_rva::kSigGuiObjAttachBack,
                sizeof(s6_render_rva::kSigGuiObjAttachBack))) { ++tree_ok; ++ok; } else { ++fail; }

        if (mts_install_detour(
                "S6R1t4_GuiObjAttachFront",
                ctx.exe_base + s6_render_rva::kGuiObjAttachFront,
                reinterpret_cast<void*>(&detour_gui_obj_attach_front),
                reinterpret_cast<void**>(&g_s6.orig_gui_attach_frt),
                s6_render_rva::kSigGuiObjAttachFront,
                sizeof(s6_render_rva::kSigGuiObjAttachFront))) { ++tree_ok; ++ok; } else { ++fail; }

        if (mts_install_detour(
                "S6R1t5_GuiObjInsertAfter",
                ctx.exe_base + s6_render_rva::kGuiObjInsertAfter,
                reinterpret_cast<void*>(&detour_gui_obj_insert_after),
                reinterpret_cast<void**>(&g_s6.orig_gui_ins_after),
                s6_render_rva::kSigGuiObjInsertAfter,
                sizeof(s6_render_rva::kSigGuiObjInsertAfter))) { ++tree_ok; ++ok; } else { ++fail; }

        if (tree_ok != 5u) {
            g_s6.enable_gui_tree = false;
        }
    }

    // S6R2a: CMapIconManager::CullIcons
    if (g_s6.enable_cull_icons) {
        if (mts_install_detour(
                "S6R2a_MapIconCullIcons",
                ctx.exe_base + s6_render_rva::kMapIconCullIcons,
                reinterpret_cast<void*>(&detour_cull_icons),
                reinterpret_cast<void**>(&g_s6.orig_cull_icons),
                s6_render_rva::kSigMapIconCullIcons,
                sizeof(s6_render_rva::kSigMapIconCullIcons))) {
            ++ok;
        } else {
            g_s6.enable_cull_icons = false;
            ++fail;
        }
    }

    // S6R2b: CMapIconManager::Update
    if (g_s6.enable_map_icon_mgr) {
        if (mts_install_detour(
                "S6R2b_MapIconMgrUpdate",
                ctx.exe_base + s6_render_rva::kMapIconMgrUpdate,
                reinterpret_cast<void*>(&detour_map_icon_mgr_update),
                reinterpret_cast<void**>(&g_s6.orig_map_icon_update),
                s6_render_rva::kSigMapIconMgrUpdate,
                sizeof(s6_render_rva::kSigMapIconMgrUpdate))) {
            ++ok;
        } else {
            g_s6.enable_map_icon_mgr = false;
            ++fail;
        }
    }

    // S6R6: UpdateGalacticObjIcons + UpdateIconArray<CGalacticObjectMapIcon>
    if (g_s6.enable_gal_icons) {
        if (mts_install_detour(
                "S6R6a_UpdateGalObjIcons",
                ctx.exe_base + s6_render_rva::kUpdateGalObjIcons,
                reinterpret_cast<void*>(&detour_update_gal_obj_icons),
                reinterpret_cast<void**>(&g_s6.orig_update_gal_ic),
                s6_render_rva::kSigUpdateGalObjIcons,
                sizeof(s6_render_rva::kSigUpdateGalObjIcons))) {
            ++ok;
        } else {
            ++fail;
        }

        if (mts_install_detour(
                "S6R6b_UpdateGalIconArray",
                ctx.exe_base + s6_render_rva::kUpdateGalIconArray,
                reinterpret_cast<void*>(&detour_update_gal_icon_array),
                reinterpret_cast<void**>(&g_s6.orig_update_gal_arr),
                s6_render_rva::kSigUpdateGalIconArray,
                sizeof(s6_render_rva::kSigUpdateGalIconArray))) {
            ++ok;
        } else {
            ++fail;
        }
    }

    // S6R3a + S6R3b: CGui::HandleInput + mid-function parallel widget filter
    if (g_s6.enable_input_fast) {
        if (mts_install_detour(
                "S6R3a_GuiHandleInput",
                ctx.exe_base + s6_render_rva::kGuiHandleInput,
                reinterpret_cast<void*>(&detour_gui_handle_input),
                reinterpret_cast<void**>(&g_s6.orig_gui_handle_in),
                s6_render_rva::kSigGuiHandleInput,
                sizeof(s6_render_rva::kSigGuiHandleInput))) {
            ++ok;
        } else {
            ++fail;
        }

        if (s6_install_gui_loop_patch(ctx.exe_base)) {
            ++ok;
        } else {
            ++fail;
        }
    }

    // S6R4: Cached GetDoubleClickTime IAT hook
    if (g_s6.enable_dblclick_cache) {
        if (s6_install_dblclick_iat_hook(ctx.exe_base)) {
            ++ok;
        } else {
            g_s6.enable_dblclick_cache = false;
            ++fail;
        }
    }

    // S6R5a + S6R5b + S6R5c pre-gate: Smart Galaxy-Map Fast-Forward Pacing + Minimized Skip
    if (g_s6.enable_render_pace) {
        if (mts_install_detour(
                "S6R5a_AppUpdateOneFrame",
                ctx.exe_base + s6_render_rva::kAppUpdateOneFrame,
                reinterpret_cast<void*>(&detour_app_update_one_frame),
                reinterpret_cast<void**>(&g_s6.orig_update_frame),
                s6_render_rva::kSigAppUpdateOneFrame,
                sizeof(s6_render_rva::kSigAppUpdateOneFrame))) {
            ++ok;
        } else {
            ++fail;
        }

        if (mts_install_detour(
                "S6R5b_InGameIdlerRender",
                ctx.exe_base + s6_render_rva::kInGameIdlerRender,
                reinterpret_cast<void*>(&detour_ingame_idler_render),
                reinterpret_cast<void**>(&g_s6.orig_ingame_render),
                s6_render_rva::kSigInGameIdlerRender,
                sizeof(s6_render_rva::kSigInGameIdlerRender))) {
            ++ok;
        } else {
            ++fail;
        }

        mts_set_midtick_pregate(&s6_should_allow_midtick_render);
    }

    // S6R7: Smooth interactive zoom/pan/system-entry frame budget
    if (g_s6.enable_smooth_interact) {
        if (mts_install_detour(
                "S6R7_UpdateTickSpeed",
                ctx.exe_base + s6_render_rva::kUpdateTickSpeed,
                reinterpret_cast<void*>(&detour_update_tick_speed),
                reinterpret_cast<void**>(&g_s6.orig_update_tick_spd),
                s6_render_rva::kSigUpdateTickSpeed,
                sizeof(s6_render_rva::kSigUpdateTickSpeed))) {
            ++ok;
        } else {
            g_s6.enable_smooth_interact = false;
            ++fail;
        }
    }

    g_s6.hooks_ok     = ok;
    g_s6.hooks_failed = fail;

    res.enabled      = true;
    res.installed    = (ok > 0u);
    res.hooks_ok     = ok;
    res.hooks_failed = fail;
    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "gui=%d(tree=%d) cull=%d icons=%d gal=%d input=%d dblclk=%d pace=%d smooth=%d thr=%u fast_hz=%d grace=%dms",
        g_s6.enable_gui_collect ? 1 : 0,
        g_s6.enable_gui_tree ? 1 : 0,
        g_s6.enable_cull_icons ? 1 : 0,
        g_s6.enable_map_icon_mgr ? 1 : 0,
        g_s6.enable_gal_icons ? 1 : 0,
        g_s6.enable_input_fast ? 1 : 0,
        g_s6.enable_dblclick_cache ? 1 : 0,
        g_s6.enable_render_pace ? 1 : 0,
        g_s6.enable_smooth_interact ? 1 : 0,
        g_s6.pool.total_threads(),
        g_s6.fast_hz,
        g_s6.grace_ms);
    return res;
}

void shutdown_opt_s6_render(bool process_terminating) {
    if (!g_s6.enabled) return;
    if (!process_terminating) {
        mts_set_midtick_pregate(nullptr);
        s6_restore_dblclick_iat_hook();
    }
    g_s6.pool.shutdown(process_terminating);
}

void append_opt_s6_render_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!g_s6.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": true, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"worker_threads\": %u, "
        "\"fast_hz\": %d, "
        "\"grace_ms\": %d, "
        "\"smooth_interact\": %s, "
        "\"gui_collect_calls\": %llu, "
        "\"gui_mirror_hits\": %llu, "
        "\"gui_mirror_rebuilds\": %llu, "
        "\"gui_mirror_par_scans\": %llu, "
        "\"gui_mirror_nodes_prescanned\": %llu, "
        "\"gui_subtree_hits\": %llu, "
        "\"gui_subtree_rebuilds\": %llu, "
        "\"gui_subtree_nodes_prescanned\": %llu, "
        "\"gui_subtree_downgrades\": %llu, "
        "\"gui_mirror_reentrant_bails\": %llu, "
        "\"gui_mirror_max_sibs\": %u, "
        "\"gui_mirror_max_sub_nodes\": %u, "
        "\"gui_nodes_visited\": %llu, "
        "\"gui_nodes_skipped\": %llu, "
        "\"gui_nodes_emitted\": %llu, "
        "\"cull_icons_calls\": %llu, "
        "\"cull_icons_scanned\": %llu, "
        "\"cull_gal_skipped\": %llu, "
        "\"cull_clusters_applied\": %llu, "
        "\"cull_singletons_elided\": %llu, "
        "\"icon_mgr_calls\": %llu, "
        "\"icon_mgr_min_skipped\": %llu, "
        "\"icon_mgr_ff_skipped\": %llu, "
        "\"gal_icons_calls\": %llu, "
        "\"gal_icons_sysview_skip\": %llu, "
        "\"gal_arr_sys_bulk_prunes\": %llu, "
        "\"gal_arr_offscreen_skip\": %llu, "
        "\"gal_arr_onscreen_run\": %llu, "
        "\"handle_input_calls\": %llu, "
        "\"handle_input_min_skip\": %llu, "
        "\"handle_input_mid_skip\": %llu, "
        "\"handle_input_ff_skip\": %llu, "
        "\"handle_input_evt_wakes\": %llu, "
        "\"gui_loop_calls\": %llu, "
        "\"gui_loop_par_calls\": %llu, "
        "\"gui_loop_scanned\": %llu, "
        "\"gui_loop_devirt_v38\": %llu, "
        "\"gui_loop_devirt_vd0\": %llu, "
        "\"dblclick_calls\": %llu, "
        "\"dblclick_refreshes\": %llu, "
        "\"midtick_pregate_skips\": %llu, "
        "\"midtick_frames_seen\": %llu, "
        "\"midtick_min_skipped\": %llu, "
        "\"midtick_ff_skipped\": %llu, "
        "\"outer_renders_seen\": %llu, "
        "\"outer_min_skipped\": %llu, "
        "\"outer_min_drains\": %llu, "
        "\"outer_ff_skipped\": %llu, "
        "\"native_fps_restores\": %llu, "
        "\"smooth_ticks_deferred\": %llu, "
        "\"smooth_bursts_triggered\": %llu, "
        "\"hwnd_found\": %d, "
        "\"cam_change_events\": %llu, "
        "\"input_active_events\": %llu, "
        "\"diag_last_viewed_sys\": %d, "
        "\"diag_last_speed\": %d, "
        "\"diag_last_paused\": %u"
        "}",
        g_s6.hooks_ok,
        g_s6.hooks_failed,
        g_s6.pool.total_threads(),
        g_s6.fast_hz,
        g_s6.grace_ms,
        g_s6.enable_smooth_interact ? "true" : "false",
        static_cast<unsigned long long>(g_s6.gui_collect_calls),
        static_cast<unsigned long long>(g_s6.sibling_mirrors.hits),
        static_cast<unsigned long long>(g_s6.sibling_mirrors.rebuilds),
        static_cast<unsigned long long>(g_s6.sibling_mirrors.par_scans),
        static_cast<unsigned long long>(g_s6.sibling_mirrors.nodes_prescanned),
        static_cast<unsigned long long>(g_s6.sibling_mirrors.subtree_hits),
        static_cast<unsigned long long>(g_s6.sibling_mirrors.subtree_rebuilds),
        static_cast<unsigned long long>(g_s6.sibling_mirrors.subtree_nodes_prescan),
        static_cast<unsigned long long>(g_s6.sibling_mirrors.subtree_downgrades),
        static_cast<unsigned long long>(g_s6.sibling_mirrors.reentrant_bails),
        g_s6.sibling_mirrors.max_siblings_seen,
        g_s6.sibling_mirrors.max_subtree_nodes_seen,
        static_cast<unsigned long long>(g_s6.gui_nodes_visited),
        static_cast<unsigned long long>(g_s6.gui_nodes_skipped),
        static_cast<unsigned long long>(g_s6.gui_nodes_emitted),
        static_cast<unsigned long long>(g_s6.cull_icons_calls),
        static_cast<unsigned long long>(g_s6.cull_icons_scanned),
        static_cast<unsigned long long>(g_s6.cull_gal_skipped),
        static_cast<unsigned long long>(g_s6.cull_clusters_applied),
        static_cast<unsigned long long>(g_s6.cull_singletons_elided),
        static_cast<unsigned long long>(g_s6.icon_mgr_calls),
        static_cast<unsigned long long>(g_s6.icon_mgr_min_skipped),
        static_cast<unsigned long long>(g_s6.icon_mgr_ff_skipped),
        static_cast<unsigned long long>(g_s6.gal_icons_calls),
        static_cast<unsigned long long>(g_s6.gal_icons_sysview_skip),
        static_cast<unsigned long long>(g_s6.gal_arr_sys_bulk_prunes),
        static_cast<unsigned long long>(g_s6.gal_arr_offscreen_skip),
        static_cast<unsigned long long>(g_s6.gal_arr_onscreen_run),
        static_cast<unsigned long long>(g_s6.handle_input_calls),
        static_cast<unsigned long long>(g_s6.handle_input_min_skip),
        static_cast<unsigned long long>(g_s6.handle_input_mid_skip),
        static_cast<unsigned long long>(g_s6.handle_input_ff_skip),
        static_cast<unsigned long long>(g_s6.handle_input_evt_wakes),
        static_cast<unsigned long long>(g_s6.gui_loop_calls),
        static_cast<unsigned long long>(g_s6.gui_loop_par_calls),
        static_cast<unsigned long long>(g_s6.gui_loop_scanned),
        static_cast<unsigned long long>(g_s6.gui_loop_devirt_v38),
        static_cast<unsigned long long>(g_s6.gui_loop_devirt_vd0),
        static_cast<unsigned long long>(g_s6.dblclick_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s6.dblclick_refreshes.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s6.midtick_pregate_skips),
        static_cast<unsigned long long>(g_s6.midtick_frames_seen),
        static_cast<unsigned long long>(g_s6.midtick_min_skipped),
        static_cast<unsigned long long>(g_s6.midtick_ff_skipped),
        static_cast<unsigned long long>(g_s6.outer_renders_seen),
        static_cast<unsigned long long>(g_s6.outer_min_skipped),
        static_cast<unsigned long long>(g_s6.outer_min_drains),
        static_cast<unsigned long long>(g_s6.outer_ff_skipped),
        static_cast<unsigned long long>(g_s6.native_fps_restores),
        static_cast<unsigned long long>(g_s6.smooth_ticks_deferred),
        static_cast<unsigned long long>(g_s6.smooth_bursts_triggered),
        g_s6.main_hwnd ? 1 : 0,
        static_cast<unsigned long long>(g_s6.cam_change_events),
        static_cast<unsigned long long>(g_s6.input_active_events),
        g_s6.diag_last_viewed_sys,
        g_s6.diag_last_speed,
        static_cast<unsigned>(g_s6.diag_last_paused));
}

} // namespace mts
