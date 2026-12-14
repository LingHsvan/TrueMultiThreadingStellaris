#include "opt_mac_render.h"

#if __has_include("opt_mac_scheduler.h")
#include "opt_mac_scheduler.h"
#define MTS_MAC_HAS_SCHEDULER_HDR 1
#else
#define MTS_MAC_HAS_SCHEDULER_HDR 0
#endif

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <new>

#if defined(__APPLE__)
#include <dlfcn.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
extern "C" {
void* objc_autoreleasePoolPush(void);
void  objc_autoreleasePoolPop(void* pool);
}
#endif

namespace mts::mac {

namespace {

using AppUpdateOneFrameFn   = void (*)(void* app, uint8_t b_outer_loop);
using InGameIdlerRenderFn   = void (*)(void* idler, uint8_t b_allow_throttle);
using UpdateTickSpeedFn     = uint8_t (*)(void* idler, float dt);
using CollectRenderObjFn    = void (*)(
    void*          gui_gfx,
    const float*   parent_mat,
    void*          first_node,
    const int32_t* clip_rect,
    void*          out_render,
    void*          out_hover,
    void*          out_extra);
using C2dObjDtorFn          = void (*)(void* self);
using C2dObjUnlinkFn        = void (*)(void* self);
using C2dObjAttachFn        = void (*)(void* self, void* target);
using MapIconCullIconsFn    = void (*)(void* mgr);
using MapIconMgrUpdateFn    = void (*)(void* mgr);
using UpdateGalObjIconsFn   = void (*)(void* mgr);
using UpdateGalIconArrayFn  = void (*)(void* gal_icons, void* pool, void* all_icons);
using GuiHandleInputFn      = void (*)(void* gui, void* mouse, void* arg3, void* events);
using GfxOpenGLUpdateVBFn   = void (*)(
    void*              gfx,
    uint32_t*          vb,
    const void* const* chunks,
    const uint32_t*    counts,
    int32_t            num_chunks,
    uint64_t           x5,
    uint64_t           x6);
using GlBindBufferArbFn     = void (*)(uint32_t target, uint32_t buffer);
using GlBufferDataArbFn     = void (*)(uint32_t target, intptr_t size, const void* data, uint32_t usage);
using GlBufferSubDataArbFn  = void (*)(uint32_t target, intptr_t offset, intptr_t size, const void* data);

using CArrayInsertAtFn      = void* (*)(void* arr, int32_t idx, void** elem);
struct TaskPoolPair {
    void*   pool;
    int64_t one;
};
using TaskPoolPairFn        = TaskPoolPair (*)();
using TaskPForDescInitFn    = void (*)(
    void*   desc,
    int32_t begin,
    int32_t end,
    int32_t grain_mode,
    int32_t max_threads,
    void*   pool_pair);
using GalIconParallelForFn  = void (*)(
    void*    desc,
    void**   pp_array,
    void*    pdx_pool,
    uint64_t zero_arg,
    uint64_t one_hi_arg,
    void*    pfor_ctx);

// ============================================================================
// Apple Silicon Persistent P-Core Worker Pool (128B padded, QOS_CLASS_USER_INITIATED)
// NEVER uses QOS_CLASS_USER_INTERACTIVE (prevents AppleMetalOpenGLRenderer inversion).
// ============================================================================

class alignas(kAppleCacheLine) MacRenderWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers);

    void configure(uint32_t total_threads) noexcept {
        total_threads_ = (total_threads < 1u) ? 1u : (total_threads > 12u ? 12u : total_threads);
    }

    uint32_t total_threads() const noexcept { return total_threads_; }

    void ensure_started() noexcept {
        if (started_.load(std::memory_order_acquire)) return;
#if defined(__APPLE__)
        pthread_mutex_lock(&mutex_);
        if (!started_.load(std::memory_order_relaxed) && !stopping_.load(std::memory_order_acquire)) {
            const uint32_t bg_count = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
            workers_.reserve(bg_count);
            for (uint32_t i = 0; i < bg_count; ++i) {
                auto* arg = new (std::nothrow) WorkerArg{ this, i + 1u };
                if (!arg) break;
                pthread_t tid{};
                pthread_attr_t attr{};
                pthread_attr_init(&attr);
                // Keep simulation/GUI helpers at USER_INITIATED so Metal GCD queues never starve
                pthread_attr_set_qos_class_np(&attr, QOS_CLASS_USER_INITIATED, 0);
                const int rc = pthread_create(&tid, &attr, &MacRenderWorkerPool::thread_proc, arg);
                pthread_attr_destroy(&attr);
                if (rc != 0) {
                    delete arg;
                    break;
                }
                workers_.push_back(tid);
            }
            active_total_ = static_cast<uint32_t>(workers_.size()) + 1u;
            started_.store(true, std::memory_order_release);
        }
        pthread_mutex_unlock(&mutex_);
#else
        active_total_ = 1u;
        started_.store(true, std::memory_order_release);
#endif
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
#if defined(__APPLE__)
        const uint32_t bg = active_total_ - 1u;
        job_fn_           = fn;
        job_ctx_          = ctx;
        job_num_workers_  = n;
        remaining_.store(bg, std::memory_order_release);

        pthread_mutex_lock(&mutex_);
        gen_.fetch_add(1u, std::memory_order_release);
        if (sleeping_count_.load(std::memory_order_acquire) > 0u) {
            pthread_cond_broadcast(&cv_);
        }
        pthread_mutex_unlock(&mutex_);

        // Main thread runs worker slice 0
        fn(ctx, 0u, n);

        // Calibrated ARM64 ISB spin before yield while waiting for P-core workers
        uint32_t spin = 0u;
        while (remaining_.load(std::memory_order_acquire) != 0u) {
            if (spin < 256u) {
                asm volatile("isb" ::: "memory");
                ++spin;
            } else {
                sched_yield();
            }
        }
#else
        fn(ctx, 0u, 1u);
#endif
    }

    void shutdown() noexcept {
        stopping_.store(true, std::memory_order_release);
        if (!started_.load(std::memory_order_acquire)) return;
#if defined(__APPLE__)
        pthread_mutex_lock(&mutex_);
        gen_.fetch_add(1u, std::memory_order_release);
        pthread_cond_broadcast(&cv_);
        pthread_mutex_unlock(&mutex_);
        for (pthread_t t : workers_) {
            pthread_join(t, nullptr);
        }
        workers_.clear();
#endif
        started_.store(false, std::memory_order_release);
        active_total_ = 1u;
        stopping_.store(false, std::memory_order_release);
    }

private:
    struct WorkerArg {
        MacRenderWorkerPool* self;
        uint32_t             idx;
    };

#if defined(__APPLE__)
    static void* thread_proc(void* lp) {
        auto* arg = static_cast<WorkerArg*>(lp);
        auto* self = arg->self;
        const uint32_t my_idx = arg->idx;
        delete arg;

        pthread_setname_np("MTS_Render");
        pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);

        uint64_t seen_gen = 0u;
        for (;;) {
            uint64_t cur_gen = self->gen_.load(std::memory_order_acquire);
            if (cur_gen == seen_gen) {
                bool woke = false;
                for (uint32_t s = 0u; s < 160u; ++s) {
                    asm volatile("isb" ::: "memory");
                    cur_gen = self->gen_.load(std::memory_order_acquire);
                    if (cur_gen != seen_gen || self->stopping_.load(std::memory_order_acquire)) {
                        woke = true;
                        break;
                    }
                }
                if (!woke) {
                    pthread_mutex_lock(&self->mutex_);
                    self->sleeping_count_.fetch_add(1u, std::memory_order_acq_rel);
                    while (self->gen_.load(std::memory_order_acquire) == seen_gen &&
                           !self->stopping_.load(std::memory_order_acquire)) {
                        pthread_cond_wait(&self->cv_, &self->mutex_);
                    }
                    self->sleeping_count_.fetch_sub(1u, std::memory_order_acq_rel);
                    cur_gen = self->gen_.load(std::memory_order_acquire);
                    pthread_mutex_unlock(&self->mutex_);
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
        return nullptr;
    }

    pthread_mutex_t         mutex_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t          cv_    = PTHREAD_COND_INITIALIZER;
    std::vector<pthread_t>  workers_;
#endif

    uint32_t                total_threads_   = 8u;
    uint32_t                active_total_    = 1u;
    std::atomic<bool>       started_{ false };
    std::atomic<bool>       stopping_{ false };
    alignas(kAppleCacheLine) std::atomic<uint64_t> gen_{ 0u };
    alignas(kAppleCacheLine) std::atomic<uint32_t> remaining_{ 0u };
    alignas(kAppleCacheLine) std::atomic<uint32_t> sleeping_count_{ 0u };
    TaskFn                  job_fn_          = nullptr;
    void*                   job_ctx_         = nullptr;
    uint32_t                job_num_workers_ = 1u;
};

static constexpr int32_t kDefaultSmoothHoldMs   = 150;
static constexpr int32_t kDefaultSmoothBudgetMs = 10;

struct MacPointD {
    double x;
    double y;
};

struct MacRectD {
    double x;
    double y;
    double w;
    double h;
};

struct alignas(kAppleCacheLine) MacRenderRuntime {
    uintptr_t exe_base = 0;
    MacLogFn  log_fn   = nullptr;

    bool enabled                = false;
    bool enable_gui_collect     = false;
    bool enable_gui_tree        = false;
    bool enable_cull_icons      = false;
    bool enable_map_icon_mgr    = false;
    bool enable_gal_icons       = false;
    bool enable_input_fast      = false;
    bool enable_render_pace     = false;
    bool enable_smooth_interact = false;
    bool enable_vbo_orphan      = false;
    bool enable_app_nap_disable = false;

    int32_t fast_hz             = -1;
    int32_t grace_ms            = 500;
    int32_t smooth_ms           = kDefaultSmoothHoldMs;
    int32_t smooth_tick_ms      = kDefaultSmoothBudgetMs;

    int64_t cntfrq_hz                      = 24000000;
    int64_t pace_interval_ticks            = 0;
    int64_t icon_interval_ticks            = 0;
    int64_t min_drain_interval_ticks       = 6000000;  // 250 ms (4 Hz)
    int64_t ff_drain_interval_ticks        = 12000000; // 500 ms (2 Hz)
    int64_t smooth_window_ticks            = 0;
    int64_t smooth_sys_window_ticks        = 0;
    int64_t smooth_tick_budget_ticks       = 0;
    int64_t smooth_frame_period_ticks      = 0;
    int64_t smooth_cam_sample_period_ticks = 0;
    int64_t cam_input_grace_ticks          = 0;
    int64_t poll_16ms_ticks                = 384000;   // ~16 ms @ 24 MHz
    int64_t pregate_ttl_ticks              = 24000;    // ~1.0 ms @ 24 MHz

    // App Nap token
    void* app_nap_token = nullptr;

    // Trampolines
    AppUpdateOneFrameFn  orig_update_frame    = nullptr;
    InGameIdlerRenderFn  orig_ingame_render   = nullptr;
    UpdateTickSpeedFn    orig_update_tick_spd = nullptr;
    CollectRenderObjFn   orig_collect_render  = nullptr;
    C2dObjDtorFn         orig_c2d_dtor        = nullptr;
    C2dObjUnlinkFn       orig_c2d_unlink      = nullptr;
    C2dObjAttachFn       orig_c2d_attach_back = nullptr;
    C2dObjAttachFn       orig_c2d_attach_frt  = nullptr;
    C2dObjAttachFn       orig_c2d_ins_after   = nullptr;
    MapIconCullIconsFn   orig_cull_icons      = nullptr;
    MapIconMgrUpdateFn   orig_map_icon_update = nullptr;
    UpdateGalObjIconsFn  orig_update_gal_ic   = nullptr;
    UpdateGalIconArrayFn orig_update_gal_arr  = nullptr;
    GuiHandleInputFn     orig_gui_handle_in   = nullptr;
    GfxOpenGLUpdateVBFn  orig_gfx_update_vb   = nullptr;

    // Engine helpers
    CArrayInsertAtFn       fn_carray_insert_at = nullptr;
    TaskPoolPairFn         fn_task_pool_pair   = nullptr;
    TaskPForDescInitFn     fn_pfor_desc_init   = nullptr;
    GalIconParallelForFn   fn_gal_icon_pfor    = nullptr;
    MacGuiCollectCallbacks gui_cb{};
    MacCullIconsCallbacks  cull_cb{};

    // Worker pool & mirrors
    MacRenderWorkerPool    pool;
    MacSiblingMirrorTable  sibling_mirrors{};
    std::vector<void*>     gal_removed_scratch;
    std::vector<void*>     gal_active_scratch;
    MacCullIconsScratch    cull_scratch{};
    MacPaceState           pace_state{};

    // Main-thread runtime state
    bool     in_midtick_frame         = false;
    bool     in_outer_render          = false;
    double   last_cursor_x            = -99999.0;
    double   last_cursor_y            = -99999.0;
    bool     cursor_initialized       = false;
    int64_t  last_input_poll_ticks    = 0;
    bool     cached_input_active      = false;
    int64_t  last_active_poll_ticks   = 0;
    bool     cached_cocoa_active      = true;
    int64_t  pregate_cache_ticks      = 0;
    bool     pregate_cached_allow     = true;

    // S6R7 smooth interact state
    int64_t  smooth_until_tick            = 0;
    int64_t  last_tick_ticks              = 0;
    uint32_t rendered_since_tick          = 1u;
    int64_t  cam_input_until_tick         = 0;
    double   last_evt_cursor_x            = -99999.0;
    double   last_evt_cursor_y            = -99999.0;
    bool     evt_cursor_initialized       = false;
    bool     smooth_cam_initialized       = false;
    int32_t  smooth_last_viewed_sys       = -2;
    float    smooth_last_vp[16]           = {};
    float    smooth_last_pos[3]           = {};
    int64_t  smooth_last_sample_tick      = 0;
    bool     smooth_budget_win_active     = false;
    int64_t  smooth_budget_win_start_tick = 0;
    int64_t  smooth_sim_used_ticks        = 0;
    uint32_t smooth_ticks_in_window       = 0u;
    int64_t  smooth_est_subtick_ticks     = 0;
    int64_t  smooth_last_day_tick_ticks   = 0;

    // Counters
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
    uint64_t smooth_lock_suppressed  = 0;
    int32_t  ever_viewed_sys         = -1;
    uint64_t sys_view_frames         = 0;
    uint64_t vbo_orphan_uploads      = 0;
    uint64_t vbo_orphan_bytes        = 0;
    uint64_t vbo_fallback_uploads    = 0;

    uint32_t hooks_ok     = 0;
    uint32_t hooks_failed = 0;
};

MacRenderRuntime g_mr{};

static inline bool mac_float_arr_changed(const float* a, const float* b, size_t n, float eps) noexcept {
    for (size_t i = 0; i < n; ++i) {
        if (std::fabs(a[i] - b[i]) > eps) {
            return true;
        }
    }
    return false;
}

#if defined(__APPLE__)

static id mac_get_live_nsapp() noexcept {
    static bool s_looked_up = false;
    static id*  s_ns_app_ptr = nullptr;
    if (!s_looked_up) {
        s_looked_up  = true;
        s_ns_app_ptr = reinterpret_cast<id*>(dlsym(RTLD_DEFAULT, "NSApp"));
    }
    return s_ns_app_ptr ? *s_ns_app_ptr : nullptr;
}

static bool mac_cocoa_window_visible_poll() noexcept {
    void* pool = objc_autoreleasePoolPush();
    bool visible = true;
    id app = mac_get_live_nsapp();
    if (app) {
        const SEL s_hidden = sel_registerName("isHidden");
        if (((BOOL(*)(id, SEL))objc_msgSend)(app, s_hidden) != NO) {
            visible = false;
        } else {
            id win = ((id(*)(id, SEL))objc_msgSend)(app, sel_registerName("mainWindow"));
            if (!win) {
                win = ((id(*)(id, SEL))objc_msgSend)(app, sel_registerName("keyWindow"));
            }
            if (win &&
                ((BOOL(*)(id, SEL))objc_msgSend)(win, sel_registerName("isMiniaturized")) != NO) {
                visible = false;
            }
        }
    }
    objc_autoreleasePoolPop(pool);
    return visible;
}

static bool mac_cocoa_focused_or_cursor_inside(double* out_x, double* out_y) noexcept {
    void* pool = objc_autoreleasePoolPush();
    bool inside = false;
    id app = mac_get_live_nsapp();
    if (app) {
        Class ns_evt_cls = objc_getClass("NSEvent");
        if (ns_evt_cls) {
            const MacPointD pt = ((MacPointD(*)(Class, SEL))objc_msgSend)(
                ns_evt_cls, sel_registerName("mouseLocation"));
            if (out_x) *out_x = pt.x;
            if (out_y) *out_y = pt.y;

            if (((BOOL(*)(id, SEL))objc_msgSend)(app, sel_registerName("isActive")) != NO) {
                inside = true;
            } else {
                id win = ((id(*)(id, SEL))objc_msgSend)(app, sel_registerName("mainWindow"));
                if (!win) {
                    win = ((id(*)(id, SEL))objc_msgSend)(app, sel_registerName("keyWindow"));
                }
                if (win) {
                    const MacRectD rc = ((MacRectD(*)(id, SEL))objc_msgSend)(
                        win, sel_registerName("frame"));
                    if (pt.x >= rc.x && pt.x < (rc.x + rc.w) &&
                        pt.y >= rc.y && pt.y < (rc.y + rc.h)) {
                        inside = true;
                    }
                }
            }
        } else {
            inside = (((BOOL(*)(id, SEL))objc_msgSend)(app, sel_registerName("isActive")) != NO);
        }
    }
    objc_autoreleasePoolPop(pool);
    return inside;
}

static uint64_t mac_cocoa_pressed_mouse_buttons() noexcept {
    Class ns_evt_cls = objc_getClass("NSEvent");
    if (!ns_evt_cls) return 0u;
    return ((uint64_t(*)(Class, SEL))objc_msgSend)(
        ns_evt_cls, sel_registerName("pressedMouseButtons"));
}

#else

static bool mac_cocoa_window_visible_poll() noexcept { return true; }
static bool mac_cocoa_focused_or_cursor_inside(double*, double*) noexcept { return false; }
static uint64_t mac_cocoa_pressed_mouse_buttons() noexcept { return 0u; }

#endif

static inline bool mac_is_true_midtick_render() noexcept {
    if (!g_mr.exe_base) return false;
    auto* const idler = *reinterpret_cast<const uint8_t* const*>(
        g_mr.exe_base + render_rva::kGlobalInGameIdlerPtr);
    if (!idler) return false;
    return (*reinterpret_cast<const uint8_t*>(g_mr.exe_base + render_rva::kGlobalInMidTickFlag) != 0u) &&
           (*reinterpret_cast<const uint8_t*>(g_mr.exe_base + render_rva::kGlobalInMidTickFlag2) != 0u);
}

static inline bool mac_read_window_active(int64_t now_ticks) noexcept {
    if (!g_mr.exe_base) return true;
    auto* const gfx = *reinterpret_cast<const uint8_t* const*>(
        g_mr.exe_base + render_rva::kGlobalGraphicsPtr);
    if (gfx && gfx[render_rva::kOffGraphicsActive] == 0u) {
        return false;
    }
    if (g_mr.last_active_poll_ticks == 0 ||
        (now_ticks - g_mr.last_active_poll_ticks) >= g_mr.poll_16ms_ticks) {
        g_mr.last_active_poll_ticks = now_ticks;
        g_mr.cached_cocoa_active    = mac_cocoa_window_visible_poll();
    }
    return g_mr.cached_cocoa_active;
}

static bool mac_check_user_input_active(int64_t now_ticks) noexcept {
    if (g_mr.last_input_poll_ticks != 0 &&
        (now_ticks - g_mr.last_input_poll_ticks) < g_mr.poll_16ms_ticks) {
        return g_mr.cached_input_active;
    }
    g_mr.last_input_poll_ticks = now_ticks;

    double px = 0.0;
    double py = 0.0;
    if (!mac_cocoa_focused_or_cursor_inside(&px, &py)) {
        g_mr.cached_input_active = false;
        return false;
    }

    if (!g_mr.cursor_initialized) {
        g_mr.last_cursor_x      = px;
        g_mr.last_cursor_y      = py;
        g_mr.cursor_initialized = true;
    } else if (std::fabs(px - g_mr.last_cursor_x) >= 0.5 ||
               std::fabs(py - g_mr.last_cursor_y) >= 0.5) {
        g_mr.last_cursor_x       = px;
        g_mr.last_cursor_y       = py;
        g_mr.cached_input_active = true;
        return true;
    }

    if (mac_cocoa_pressed_mouse_buttons() != 0u) {
        g_mr.cached_input_active = true;
        return true;
    }

    g_mr.cached_input_active = false;
    return false;
}

static inline void mac_bump_smooth_interact(int64_t now_ticks, bool is_sys_switch) noexcept {
    if (!g_mr.enable_smooth_interact) return;
    const int64_t target = now_ticks + (is_sys_switch ? g_mr.smooth_sys_window_ticks : g_mr.smooth_window_ticks);
    if (now_ticks >= g_mr.smooth_until_tick) {
        ++g_mr.smooth_bursts_triggered;
    }
    if (target > g_mr.smooth_until_tick) {
        g_mr.smooth_until_tick = target;
    }
}

static MacPaceDecision mac_eval_live_pace(int64_t now_ticks) noexcept {
    if (g_mr.exe_base == 0u) {
        return MacPaceDecision{};
    }
    MacPaceInput in{};
    in.now_ticks     = now_ticks;
    in.window_active = mac_read_window_active(now_ticks);

    auto* const idler = *reinterpret_cast<const uint8_t* const*>(
        g_mr.exe_base + render_rva::kGlobalInGameIdlerPtr);
    in.has_idler = (idler != nullptr);
    if (idler != nullptr) {
        in.exiting          = (idler[render_rva::kOffIdlerExiting] != 0u);
        in.viewed_system_id = *reinterpret_cast<const int32_t*>(idler + render_rva::kOffIdlerViewedSys);
        if (in.viewed_system_id != -1) {
            g_mr.ever_viewed_sys = in.viewed_system_id;
            ++g_mr.sys_view_frames;
        }
        in.game_speed       = *reinterpret_cast<const int32_t*>(idler + render_rva::kOffIdlerGameSpeed);
        in.game_paused      = idler[render_rva::kOffIdlerGamePaused];
        std::memcpy(in.cam_vp,  idler + render_rva::kOffIdlerCamVp,  sizeof(in.cam_vp));
        std::memcpy(in.cam_pos, idler + render_rva::kOffIdlerCamPos, sizeof(in.cam_pos));
    }

    if (in.window_active && in.has_idler && !in.exiting &&
        g_mr.fast_hz >= 0 &&
        in.game_paused == 0u && in.game_speed >= 3) {
        in.user_input_active = mac_check_user_input_active(now_ticks);
    }

    if (g_mr.enable_smooth_interact && in.window_active && in.has_idler && !in.exiting) {
        const int32_t lock_type = *reinterpret_cast<const int32_t*>(idler + render_rva::kOffIdlerCamLockType);
        const int32_t lock_id   = *reinterpret_cast<const int32_t*>(idler + render_rva::kOffIdlerCamLockId);
        const bool cam_locked   = (lock_type != 10 && lock_id != -1);

        if (cam_locked && in.game_paused == 0u && in.game_speed >= 3) {
            if ((mac_cocoa_pressed_mouse_buttons() & 0x6u) != 0u) {
                const int64_t target = now_ticks + g_mr.cam_input_grace_ticks;
                if (target > g_mr.cam_input_until_tick) {
                    g_mr.cam_input_until_tick = target;
                }
            }
        }
        const bool cam_input_active  = (now_ticks < g_mr.cam_input_until_tick);
        const bool focused_or_inside = mac_cocoa_focused_or_cursor_inside(nullptr, nullptr);
        bool is_sys_switch         = false;
        bool perceptible_cam_moved = false;
        bool lock_suppressed       = false;

        if (mac_eval_smooth_cam_trigger(
                now_ticks,
                g_mr.smooth_cam_sample_period_ticks,
                in.viewed_system_id,
                in.cam_vp,
                in.cam_pos,
                focused_or_inside,
                cam_locked,
                cam_input_active,
                &g_mr.smooth_cam_initialized,
                &g_mr.smooth_last_viewed_sys,
                g_mr.smooth_last_vp,
                g_mr.smooth_last_pos,
                &g_mr.smooth_last_sample_tick,
                &is_sys_switch,
                &perceptible_cam_moved,
                &lock_suppressed)) {
            mac_bump_smooth_interact(now_ticks, is_sys_switch);
        }
        (void)perceptible_cam_moved;
        if (lock_suppressed) {
            ++g_mr.smooth_lock_suppressed;
        }
    }

    const bool was_paced_eligible = (now_ticks >= g_mr.pace_state.input_grace_until_tick);
    const MacPaceDecision dec = mac_eval_pace_state(in, g_mr.pace_state);
    if (was_paced_eligible && dec.force_immediate) {
        ++g_mr.native_fps_restores;
    }
    return dec;
}

// ============================================================================
// S6R1 C2dObject Tree Mirror Helpers
// ============================================================================

static inline void mac_recount_active_mirrors(MacSiblingMirrorTable& tbl) noexcept {
    uint32_t cnt = 0u;
    uint32_t sub_cnt = 0u;
    for (size_t k = 0; k < kMacMaxSiblingMirrors; ++k) {
        if (tbl.parents[k] != nullptr) {
            ++cnt;
            if (tbl.slots[k].subtree_mode) {
                ++sub_cnt;
            }
        }
    }
    tbl.active_count.store(cnt, std::memory_order_relaxed);
    tbl.subtree_active_count.store(sub_cnt, std::memory_order_relaxed);
}

static inline size_t mac_promote_mirror_slot(
    MacSiblingMirrorTable& tbl,
    uint8_t*               parent,
    uint32_t               sib_count) noexcept
{
    size_t target = kMacMaxSiblingMirrors;
    for (size_t k = 0; k < kMacMaxSiblingMirrors; ++k) {
        if (tbl.parents[k] == nullptr) {
            target = k;
            break;
        }
    }
    if (target == kMacMaxSiblingMirrors) {
        uint32_t min_cnt = sib_count;
        for (size_t k = 0; k < kMacMaxSiblingMirrors; ++k) {
            if (tbl.slots[k].last_count < min_cnt) {
                min_cnt = tbl.slots[k].last_count;
                target  = k;
            }
        }
    }
    if (target == kMacMaxSiblingMirrors) {
        return kMacMaxSiblingMirrors;
    }
    auto& m = tbl.slots[target];
    tbl.parents[target]      = parent;
    m.parent                 = parent;
    m.head                   = nullptr;
    m.tail                   = nullptr;
    m.built_epoch            = 0u;
    m.built_sub_epoch        = 0u;
    m.valid                  = false;
    m.subtree_mode           = true;
    m.subtree_valid          = false;
    m.last_count             = sib_count;
    m.consecutive_rebuilds   = 0u;
    m.cooldown_frames        = 0u;
    m.sub_hits_since_rebuild = 0u;
    m.sub_churn_strikes      = 0u;
    m.siblings.clear();
    m.sub_nodes.clear();
    tbl.dirty_epoch[target].fetch_add(1u, std::memory_order_relaxed);
    tbl.subtree_dirty_epoch[target].fetch_add(1u, std::memory_order_relaxed);
    mac_recount_active_mirrors(tbl);
    return target;
}

static inline void mac_carray_push_fast(
    void* arr_ptr,
    void* elem,
    void* (*push_back_slow)(void*, int32_t, void**))
{
    auto* const arr   = static_cast<uint8_t*>(arr_ptr);
    const int32_t sz  = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    const int32_t cap = *reinterpret_cast<const int32_t*>(arr + 0x10u);
    if (sz < cap) {
        auto** const data = *reinterpret_cast<void***>(arr + 0x08u);
        data[sz] = elem;
        *reinterpret_cast<int32_t*>(arr + 0x14u) = sz + 1;
        return;
    }
    if (push_back_slow) {
        void* tmp = elem;
        push_back_slow(arr_ptr, sz, &tmp);
    }
}

struct MacGuiCollectCtx {
    uint8_t*                      gui_gfx;
    void*                         out_render;
    void*                         out_hover;
    void*                         out_extra;
    const MacGuiCollectCallbacks* cb;
    MacGuiCollectMetrics*         metrics;
    MacSiblingMirrorTable*        mirrors;
    int32_t                       mouse_sx;
    int32_t                       mouse_sy;
    float                         raw_mouse_x;
    float                         raw_mouse_y;
    float                         trunc_mouse_x;
    float                         trunc_mouse_y;
};

static inline void mac_init_collect_ctx(
    MacGuiCollectCtx&             ctx,
    uint8_t*                      gui_gfx,
    void*                         out_render,
    void*                         out_hover,
    void*                         out_extra,
    const MacGuiCollectCallbacks& cb,
    MacGuiCollectMetrics*         metrics,
    MacSiblingMirrorTable*        mirrors)
{
    ctx.gui_gfx       = gui_gfx;
    ctx.out_render    = out_render;
    ctx.out_hover     = out_hover;
    ctx.out_extra     = out_extra;
    ctx.cb            = &cb;
    ctx.metrics       = metrics;
    ctx.mirrors       = mirrors;
    ctx.mouse_sx      = 0;
    ctx.mouse_sy      = 0;
    ctx.raw_mouse_x   = *reinterpret_cast<const float*>(gui_gfx + 0x330u);
    ctx.raw_mouse_y   = *reinterpret_cast<const float*>(gui_gfx + 0x334u);
    ctx.trunc_mouse_x = std::truncf(ctx.raw_mouse_x);
    ctx.trunc_mouse_y = std::truncf(ctx.raw_mouse_y);

    if (out_hover != nullptr) {
        // Exact match to 0x0287d000..0x0287d038 (rev64 on [gui_gfx+0x2d0]!)
        const float mx_f =
            ((ctx.trunc_mouse_x * (*reinterpret_cast<const float*>(gui_gfx + 0x84u)) *
              static_cast<float>(*reinterpret_cast<const uint32_t*>(gui_gfx + 0x2d4u))) /
             static_cast<float>(*reinterpret_cast<const int32_t*>(gui_gfx + 0x28u))) +
            static_cast<float>(*reinterpret_cast<const uint32_t*>(gui_gfx + 0x2e0u));
        ctx.mouse_sx = static_cast<int32_t>(mx_f);

        const float my_f =
            ((ctx.trunc_mouse_y * (*reinterpret_cast<const float*>(gui_gfx + 0x88u)) *
              static_cast<float>(*reinterpret_cast<const uint32_t*>(gui_gfx + 0x2d0u))) /
             static_cast<float>(*reinterpret_cast<const int32_t*>(gui_gfx + 0x2cu))) +
            static_cast<float>(*reinterpret_cast<const uint32_t*>(gui_gfx + 0x2e4u));
        ctx.mouse_sy = static_cast<int32_t>(my_f);
    }
}

static inline bool mac_eval_should_render_flag14f(const uint8_t* node) noexcept {
    const int8_t b = *reinterpret_cast<const int8_t*>(node + 0x14fu);
    if (b < 0) {
        return (*reinterpret_cast<const uint64_t*>(node + 0x140u) != 0u);
    }
    return (b != 0);
}

static inline void mac_emit_visible_gui_node(
    const MacGuiCollectCtx& ctx,
    uint8_t*                node,
    const uintptr_t*        vt,
    const int32_t*          clip_rect,
    bool                    first_breaks_clip)
{
    const auto& cb = *ctx.cb;
    if (cb.visible_counter != nullptr) {
        ++(*cb.visible_counter);
    }

    if (clip_rect != nullptr && !first_breaks_clip) {
        int32_t r[4];
        if (node[0xb0] == 1u) {
            const auto* nr = reinterpret_cast<const int32_t*>(node + 0xa0u);
            r[0] = (nr[0] < clip_rect[0]) ? clip_rect[0] : nr[0];
            r[1] = (nr[1] < clip_rect[1]) ? clip_rect[1] : nr[1];
            r[2] = (nr[2] > clip_rect[2]) ? clip_rect[2] : nr[2];
            r[3] = (nr[3] > clip_rect[3]) ? clip_rect[3] : nr[3];
        } else {
            r[0] = clip_rect[0];
            r[1] = clip_rect[1];
            r[2] = clip_rect[2];
            r[3] = clip_rect[3];
        }
        node[0xb3] = 1u;
        std::memcpy(node + 0xa0u, r, 16);
    }

    // ShouldRender: vt[+0x68]
    bool should_render = false;
    const uintptr_t f_sr = vt[0x68 / 8];
    if (f_sr == cb.fn_ret_true && cb.fn_ret_true != 0u) {
        should_render = true;
    } else if (f_sr == cb.fn_ret_false && cb.fn_ret_false != 0u) {
        should_render = false;
    } else if (f_sr == cb.fn_should_render_f && cb.fn_should_render_f != 0u) {
        should_render = mac_eval_should_render_flag14f(node);
    } else {
        using BoolFn = uint8_t (*)(void*);
        should_render = (reinterpret_cast<BoolFn>(f_sr)(node) != 0u);
    }

    if (should_render) {
        const uintptr_t f_v48 = vt[0x48 / 8];
        if (f_v48 != cb.fn_ret_false || cb.fn_ret_false == 0u) {
            using PreFn = uint32_t (*)(void*);
            (void)reinterpret_cast<PreFn>(f_v48)(node);
        }
        mac_carray_push_fast(ctx.out_render, node, cb.push_back_slow);
        if (ctx.metrics) {
            ++ctx.metrics->nodes_emitted;
        }
    }

    if (ctx.out_extra != nullptr &&
        *reinterpret_cast<const uint64_t*>(node + 0x90u) != 0u) {
        mac_carray_push_fast(ctx.out_extra, node, cb.push_back_slow);
    }

    if (ctx.out_hover != nullptr &&
        *reinterpret_cast<const uint64_t*>(node + 0x90u) != 0u) {
        bool clipped_out = false;
        if (node[0xb3] != 0u) {
            const auto* nr = reinterpret_cast<const int32_t*>(node + 0xa0u);
            if (ctx.mouse_sx < nr[0] || ctx.mouse_sx >= nr[2] ||
                ctx.mouse_sy < nr[1] || ctx.mouse_sy >  nr[3]) {
                clipped_out = true;
            }
        }
        if (node[0x4e] != 0u) {
            mac_carray_push_fast(ctx.out_hover, node, cb.push_back_slow);
        } else if (!clipped_out) {
            MacVec3f b_val{ 0.0f, 0.0f, 0.0f };
            if (cb.hit_const_b != nullptr) {
                std::memcpy(&b_val, cb.hit_const_b, sizeof(MacVec3f));
            }
            const MacVec2f pos = (node[0xb3] != 0u)
                ? MacVec2f{ ctx.trunc_mouse_x, ctx.trunc_mouse_y }
                : MacVec2f{ ctx.raw_mouse_x,   ctx.raw_mouse_y };
            using HitTestFn = float (*)(
                void*, MacVec2f, const void*, const void*, uint8_t, MacVec3f);
            const auto fn_hit = reinterpret_cast<HitTestFn>(vt[0x98 / 8]);
            const float res = fn_hit(node, pos, cb.hit_const_a, cb.hit_const_b, 0u, b_val);
            if (!(res == 0.0f)) {
                mac_carray_push_fast(ctx.out_hover, node, cb.push_back_slow);
            }
        }
    }
}

static void mac_collect_render_list(
    const MacGuiCollectCtx& ctx,
    float                   parent_tx,
    float                   parent_ty,
    uint8_t*                first_node,
    const int32_t*          clip_rect);

static inline void mac_recurse_gui_children(
    const MacGuiCollectCtx& ctx,
    uint8_t*                node,
    float                   tx,
    float                   ty,
    const int32_t*          clip_rect)
{
    int32_t child_clip_buf[4];
    const int32_t* child_clip = nullptr;
    const uint8_t clip_mode = node[0xb0];
    if (clip_mode == 2u) {
        child_clip = nullptr;
    } else if (clip_mode == 1u) {
        std::memcpy(child_clip_buf, node + 0xa0u, 16);
        if (clip_rect != nullptr) {
            if (child_clip_buf[0] < clip_rect[0]) child_clip_buf[0] = clip_rect[0];
            if (child_clip_buf[1] < clip_rect[1]) child_clip_buf[1] = clip_rect[1];
            if (child_clip_buf[2] > clip_rect[2]) child_clip_buf[2] = clip_rect[2];
            if (child_clip_buf[3] > clip_rect[3]) child_clip_buf[3] = clip_rect[3];
        }
        child_clip = child_clip_buf;
    } else {
        child_clip = clip_rect;
    }

    uint8_t* const child_head = *reinterpret_cast<uint8_t**>(node + 0x78u);
    if (child_head != nullptr) {
        mac_collect_render_list(ctx, tx, ty, child_head, child_clip);
    }
}

static void mac_collect_render_list_tail(
    const MacGuiCollectCtx& ctx,
    float                   parent_tx,
    float                   parent_ty,
    uint8_t*                start_node,
    bool                    first_breaks_clip,
    const int32_t*          clip_rect,
    std::vector<uint8_t*>*  capture_out,
    uint32_t*               out_count)
{
    const auto& cb = *ctx.cb;
    uint32_t count = 0u;
    uint8_t* node  = start_node;
    while (node != nullptr) {
        ++count;
        if (capture_out != nullptr && count <= kMacMirrorMaxSiblings) {
            capture_out->push_back(node);
        }

        uint8_t* const next = *reinterpret_cast<uint8_t**>(node + 0x70u);
        if (next != nullptr) {
            __builtin_prefetch(next,          0, 3);
            __builtin_prefetch(next + 0x80u,  0, 3);
        }

        if (ctx.metrics) {
            ++ctx.metrics->nodes_visited;
        }

        auto* const vt = *reinterpret_cast<uintptr_t**>(node);

        uint8_t visible = 0u;
        const uintptr_t f_vis = vt[0x80 / 8];
        if (f_vis == cb.fn_is_visible && cb.fn_is_visible != 0u) {
            visible = node[0xb1];
        } else {
            using VisFn = uint8_t (*)(void*);
            visible = reinterpret_cast<VisFn>(f_vis)(node);
        }

        uint8_t* const first_child = *reinterpret_cast<uint8_t**>(node + 0x78u);
        bool has_vis_children = false;
        if (first_child != nullptr) {
            const uintptr_t f_cvis = vt[0x2c0 / 8];
            if (f_cvis == cb.fn_children_vis && cb.fn_children_vis != 0u) {
                has_vis_children = (node[0xf8] != 0u);
            } else if (f_cvis == cb.fn_children_ret1 && cb.fn_children_ret1 != 0u) {
                has_vis_children = true;
            } else {
                using VisFn = uint8_t (*)(void*);
                has_vis_children = (reinterpret_cast<VisFn>(f_cvis)(node) != 0u);
            }
        }

        if (visible == 0u && !has_vis_children) {
            if (ctx.metrics) {
                ++ctx.metrics->nodes_skipped;
            }
            node = next;
            continue;
        }

        const float tx = parent_tx + *reinterpret_cast<const float*>(node + 0x58u);
        const float ty = parent_ty + *reinterpret_cast<const float*>(node + 0x5cu);
        *reinterpret_cast<float*>(node + 0x60u) = tx;
        *reinterpret_cast<float*>(node + 0x64u) = ty;

        if (visible != 0u) {
            mac_emit_visible_gui_node(ctx, node, vt, clip_rect, first_breaks_clip);
        }

        if (has_vis_children) {
            mac_recurse_gui_children(ctx, node, tx, ty, clip_rect);
        }

        node = *reinterpret_cast<uint8_t**>(node + 0x70u);
    }

    if (out_count != nullptr) {
        *out_count = count;
    }
}

static void mac_collect_subtree_flat(
    const MacGuiCollectCtx& ctx,
    float                   parent_tx,
    float                   parent_ty,
    const MacSiblingMirror& m,
    const int32_t*          clip_rect)
{
    const uint32_t count = static_cast<uint32_t>(m.sub_nodes.size());
    if (count == 0u) return;

    struct DepthFrame {
        uint32_t end_idx;
        float    tx;
        float    ty;
        int32_t  clip_buf[4];
        bool     has_clip;
        bool     first_breaks_clip;
    };
    DepthFrame stack[kMacSubtreeMaxDepth + 4u];
    uint32_t depth = 0u;
    stack[0].end_idx           = count;
    stack[0].tx                = parent_tx;
    stack[0].ty                = parent_ty;
    stack[0].has_clip          = (clip_rect != nullptr);
    if (clip_rect != nullptr) {
        std::memcpy(stack[0].clip_buf, clip_rect, 16);
    }
    stack[0].first_breaks_clip = (m.sub_nodes[0].node[0xb0] == 2u);

    const MacFlatGuiNode* const nodes = m.sub_nodes.data();
    const uint8_t* const        masks = m.sub_vis_mask.data();

    uint32_t i = 0u;
    while (i < count) {
        while (depth > 0u && i >= stack[depth].end_idx) {
            --depth;
        }

        if (ctx.metrics) {
            ++ctx.metrics->nodes_visited;
        }

        const uint8_t vm = masks[i];
        if (vm == 0u) {
            if (ctx.metrics) {
                ++ctx.metrics->nodes_skipped;
            }
            i = nodes[i].subtree_end;
            continue;
        }

        uint8_t* const node = nodes[i].node;
        auto* const vt      = *reinterpret_cast<uintptr_t**>(node);

        uint8_t visible = (vm & 0x01u);
        if ((vm & 0x04u) != 0u) {
            using VisFn = uint8_t (*)(void*);
            visible = reinterpret_cast<VisFn>(vt[0x80 / 8])(node);
        }

        bool has_vis_children = ((vm & 0x02u) != 0u);
        if ((vm & 0x08u) != 0u) {
            using VisFn = uint8_t (*)(void*);
            has_vis_children = (reinterpret_cast<VisFn>(vt[0x2c0 / 8])(node) != 0u);
        }

        if (visible == 0u && !has_vis_children) {
            if (ctx.metrics) {
                ++ctx.metrics->nodes_skipped;
            }
            i = nodes[i].subtree_end;
            continue;
        }

        const DepthFrame& cur   = stack[depth];
        const int32_t* cur_clip = cur.has_clip ? cur.clip_buf : nullptr;

        const float tx = cur.tx + *reinterpret_cast<const float*>(node + 0x58u);
        const float ty = cur.ty + *reinterpret_cast<const float*>(node + 0x5cu);
        *reinterpret_cast<float*>(node + 0x60u) = tx;
        *reinterpret_cast<float*>(node + 0x64u) = ty;

        if (visible != 0u) {
            mac_emit_visible_gui_node(ctx, node, vt, cur_clip, cur.first_breaks_clip);
        }

        const uint32_t sub_end = nodes[i].subtree_end;
        if (has_vis_children && (i + 1u) < sub_end && (depth + 1u) < (kMacSubtreeMaxDepth + 4u)) {
            DepthFrame& child_f = stack[depth + 1u];
            child_f.end_idx = sub_end;
            child_f.tx      = tx;
            child_f.ty      = ty;
            const uint8_t clip_mode = node[0xb0];
            if (clip_mode == 2u) {
                child_f.has_clip = false;
            } else if (clip_mode == 1u) {
                child_f.has_clip = true;
                std::memcpy(child_f.clip_buf, node + 0xa0u, 16);
                if (cur_clip != nullptr) {
                    if (child_f.clip_buf[0] < cur_clip[0]) child_f.clip_buf[0] = cur_clip[0];
                    if (child_f.clip_buf[1] < cur_clip[1]) child_f.clip_buf[1] = cur_clip[1];
                    if (child_f.clip_buf[2] > cur_clip[2]) child_f.clip_buf[2] = cur_clip[2];
                    if (child_f.clip_buf[3] > cur_clip[3]) child_f.clip_buf[3] = cur_clip[3];
                }
            } else {
                child_f.has_clip = cur.has_clip;
                if (cur.has_clip) {
                    std::memcpy(child_f.clip_buf, cur.clip_buf, 16);
                }
            }
            child_f.first_breaks_clip = (nodes[i + 1u].node[0xb0] == 2u);
            ++depth;
            ++i;
        } else {
            i = sub_end;
        }
    }
}

static void mac_collect_render_list(
    const MacGuiCollectCtx& ctx,
    float                   parent_tx,
    float                   parent_ty,
    uint8_t*                first_node,
    const int32_t*          clip_rect)
{
    const bool first_breaks_clip = (first_node[0xb0] == 2u);
    MacSiblingMirrorTable* const tbl = ctx.mirrors;
    uint8_t* const parent = *reinterpret_cast<uint8_t**>(first_node + 0x88u);
    const bool can_mirror =
        (tbl != nullptr) &&
        (parent != nullptr) &&
        (*reinterpret_cast<uint8_t**>(parent + 0x78u) == first_node);

    if (can_mirror) {
        size_t slot = kMacMaxSiblingMirrors;
        if (tbl->active_count.load(std::memory_order_relaxed) > 0u) {
            for (size_t k = 0; k < kMacMaxSiblingMirrors; ++k) {
                if (tbl->parents[k] == parent) {
                    slot = k;
                    break;
                }
            }
        }

        if (slot < kMacMaxSiblingMirrors) {
            MacSiblingMirror& m = tbl->slots[slot];
            const uint64_t cur_epoch     = tbl->dirty_epoch[slot].load(std::memory_order_relaxed);
            const uint64_t cur_sub_epoch = tbl->subtree_dirty_epoch[slot].load(std::memory_order_relaxed);
            uint8_t* const cur_tail      = *reinterpret_cast<uint8_t**>(parent + 0x80u);

            if (m.subtree_mode) {
                bool sub_ready =
                    m.subtree_valid &&
                    (m.built_epoch == cur_epoch) &&
                    (m.built_sub_epoch == cur_sub_epoch) &&
                    (m.head == first_node) &&
                    (m.tail == cur_tail) &&
                    !m.sub_nodes.empty();

                if (!sub_ready) {
                    if (m.built_sub_epoch != 0u && m.sub_hits_since_rebuild < 4u) {
                        ++m.sub_churn_strikes;
                    } else if (m.sub_hits_since_rebuild >= 4u) {
                        m.sub_churn_strikes = 0u;
                    }
                    if (m.sub_churn_strikes >= 4u) {
                        m.subtree_mode  = false;
                        m.subtree_valid = false;
                        m.sub_nodes.clear();
                        m.sub_vis_mask.clear();
                        ++tbl->subtree_downgrades;
                        mac_recount_active_mirrors(*tbl);
                    } else if (mac_build_subtree_snapshot(first_node, m.sub_nodes)) {
                        const uint32_t sn = static_cast<uint32_t>(m.sub_nodes.size());
                        if (sn < kMacMirrorMinSiblings) {
                            tbl->parents[slot] = nullptr;
                            m.parent           = nullptr;
                            m.valid            = false;
                            m.subtree_valid    = false;
                            m.siblings.clear();
                            m.sub_nodes.clear();
                            mac_recount_active_mirrors(*tbl);
                            mac_collect_render_list_tail(
                                ctx, parent_tx, parent_ty, first_node, first_breaks_clip,
                                clip_rect, nullptr, nullptr);
                            return;
                        }
                        if (sn > tbl->max_subtree_nodes_seen) {
                            tbl->max_subtree_nodes_seen = sn;
                        }
                        m.head                   = first_node;
                        m.tail                   = cur_tail;
                        m.built_epoch            = cur_epoch;
                        m.built_sub_epoch        = cur_sub_epoch;
                        m.subtree_valid          = true;
                        m.sub_hits_since_rebuild = 0u;
                        ++tbl->subtree_rebuilds;
                        sub_ready = true;
                    } else {
                        m.subtree_mode  = false;
                        m.subtree_valid = false;
                        m.sub_nodes.clear();
                        ++tbl->subtree_downgrades;
                        mac_recount_active_mirrors(*tbl);
                    }
                } else {
                    ++tbl->subtree_hits;
                    ++m.sub_hits_since_rebuild;
                }

                if (sub_ready) {
                    const uint32_t sn = static_cast<uint32_t>(m.sub_nodes.size());
                    tbl->subtree_nodes_prescan += sn;
                    if (m.sub_vis_mask.size() < sn) {
                        m.sub_vis_mask.resize(sn);
                    }
                    if (tbl->subtree_prescan_dispatch != nullptr) {
                        tbl->subtree_prescan_dispatch(
                            m.sub_nodes.data(), m.sub_vis_mask.data(), sn, *ctx.cb, tbl->prescan_user_ctx);
                        ++tbl->par_scans;
                    } else {
                        mac_prescan_subtree_slice(m.sub_nodes.data(), m.sub_vis_mask.data(), 0u, sn, *ctx.cb);
                    }
                    mac_collect_subtree_flat(ctx, parent_tx, parent_ty, m, clip_rect);
                    return;
                }
            }

            if (m.valid &&
                m.built_epoch == cur_epoch &&
                m.head == first_node &&
                m.tail == cur_tail &&
                m.siblings.size() >= kMacMirrorMinSiblings)
            {
                m.consecutive_rebuilds = 0u;
                ++tbl->hits;
                const uint32_t n = static_cast<uint32_t>(m.siblings.size());
                tbl->nodes_prescanned += n;
                if (m.vis_mask.size() < n) {
                    m.vis_mask.resize(n);
                }

                if (tbl->prescan_dispatch != nullptr) {
                    tbl->prescan_dispatch(
                        m.siblings.data(), m.vis_mask.data(), n, *ctx.cb, tbl->prescan_user_ctx);
                    ++tbl->par_scans;
                } else {
                    mac_prescan_siblings_slice(m.siblings.data(), m.vis_mask.data(), 0u, n, *ctx.cb);
                }

                uint8_t* const* const sibs  = m.siblings.data();
                const uint8_t* const  masks = m.vis_mask.data();

                for (uint32_t i = 0u; i < n; ++i) {
                    if (ctx.metrics) {
                        ++ctx.metrics->nodes_visited;
                    }
                    const uint8_t vm = masks[i];
                    if (vm == 0u) {
                        if (ctx.metrics) {
                            ++ctx.metrics->nodes_skipped;
                        }
                        continue;
                    }

                    uint8_t* const node = sibs[i];
                    auto* const vt      = *reinterpret_cast<uintptr_t**>(node);

                    uint8_t visible = (vm & 0x01u);
                    if ((vm & 0x04u) != 0u) {
                        using VisFn = uint8_t (*)(void*);
                        visible = reinterpret_cast<VisFn>(vt[0x80 / 8])(node);
                    }

                    bool has_vis_children = ((vm & 0x02u) != 0u);
                    if ((vm & 0x08u) != 0u) {
                        using VisFn = uint8_t (*)(void*);
                        has_vis_children = (reinterpret_cast<VisFn>(vt[0x2c0 / 8])(node) != 0u);
                    }

                    if (visible == 0u && !has_vis_children) {
                        if (ctx.metrics) {
                            ++ctx.metrics->nodes_skipped;
                        }
                        continue;
                    }

                    const float tx = parent_tx + *reinterpret_cast<const float*>(node + 0x58u);
                    const float ty = parent_ty + *reinterpret_cast<const float*>(node + 0x5cu);
                    *reinterpret_cast<float*>(node + 0x60u) = tx;
                    *reinterpret_cast<float*>(node + 0x64u) = ty;

                    if (visible != 0u) {
                        mac_emit_visible_gui_node(ctx, node, vt, clip_rect, first_breaks_clip);
                    }

                    if (has_vis_children) {
                        mac_recurse_gui_children(ctx, node, tx, ty, clip_rect);
                    }

                    if (tbl->dirty_epoch[slot].load(std::memory_order_relaxed) != cur_epoch) {
                        ++tbl->reentrant_bails;
                        m.valid = false;
                        uint8_t* const next_live = *reinterpret_cast<uint8_t**>(node + 0x70u);
                        if (next_live != nullptr) {
                            mac_collect_render_list_tail(
                                ctx, parent_tx, parent_ty, next_live, first_breaks_clip,
                                clip_rect, nullptr, nullptr);
                        }
                        return;
                    }
                }
                return;
            }

            if (m.cooldown_frames > 0u) {
                --m.cooldown_frames;
                mac_collect_render_list_tail(
                    ctx, parent_tx, parent_ty, first_node, first_breaks_clip,
                    clip_rect, nullptr, nullptr);
                return;
            }

            m.valid = false;
            m.siblings.clear();
            uint32_t captured = 0u;
            mac_collect_render_list_tail(
                ctx, parent_tx, parent_ty, first_node, first_breaks_clip,
                clip_rect, &m.siblings, &captured);

            const uint64_t post_epoch = tbl->dirty_epoch[slot].load(std::memory_order_relaxed);
            uint8_t* const post_head  = *reinterpret_cast<uint8_t**>(parent + 0x78u);
            uint8_t* const post_tail  = *reinterpret_cast<uint8_t**>(parent + 0x80u);

            if (captured > tbl->max_siblings_seen) {
                tbl->max_siblings_seen = captured;
            }
            if (captured < kMacMirrorMinSiblings) {
                tbl->parents[slot] = nullptr;
                m.parent           = nullptr;
                m.valid            = false;
                m.subtree_valid    = false;
                m.siblings.clear();
                m.sub_nodes.clear();
                mac_recount_active_mirrors(*tbl);
            } else if (post_epoch == cur_epoch &&
                       post_head == first_node &&
                       captured <= kMacMirrorMaxSiblings &&
                       m.siblings.size() == captured)
            {
                m.head        = post_head;
                m.tail        = post_tail;
                m.built_epoch = cur_epoch;
                m.last_count  = captured;
                m.valid       = true;
                ++tbl->rebuilds;
                ++m.consecutive_rebuilds;
                if (m.consecutive_rebuilds >= 16u) {
                    m.cooldown_frames      = 60u;
                    m.consecutive_rebuilds = 0u;
                    m.valid                = false;
                }
            }
            return;
        }
    }

    uint32_t sib_count = 0u;
    mac_collect_render_list_tail(
        ctx, parent_tx, parent_ty, first_node, first_breaks_clip,
        clip_rect, nullptr, &sib_count);

    if (can_mirror && sib_count >= kMacMirrorMinSiblings) {
        if (sib_count > tbl->max_siblings_seen) {
            tbl->max_siblings_seen = sib_count;
        }
        mac_promote_mirror_slot(*tbl, parent, sib_count);
    }
}

struct MacSiblingPrescanJob {
    uint8_t* const*               siblings;
    uint8_t*                      vis_mask;
    uint32_t                      count;
    const MacGuiCollectCallbacks* cb;
};

static void mac_sibling_prescan_worker(void* ctx_p, uint32_t widx, uint32_t nw) {
    auto* job = static_cast<MacSiblingPrescanJob*>(ctx_p);
    const uint32_t n     = job->count;
    const uint32_t begin = static_cast<uint32_t>((static_cast<uint64_t>(n) * widx) / nw);
    const uint32_t end   = static_cast<uint32_t>((static_cast<uint64_t>(n) * (widx + 1u)) / nw);
    if (begin < end) {
        mac_prescan_siblings_slice(job->siblings, job->vis_mask, begin, end, *job->cb);
    }
}

static void mac_live_prescan_dispatch(
    uint8_t* const*               siblings,
    uint8_t*                      vis_mask,
    uint32_t                      count,
    const MacGuiCollectCallbacks& cb,
    void*)
{
    MacSiblingPrescanJob job{ siblings, vis_mask, count, &cb };
    const uint32_t want_w = (count >= 1024u) ? g_mr.pool.total_threads() : 4u;
    g_mr.pool.run_parallel(&mac_sibling_prescan_worker, &job, want_w);
}

struct MacSubtreePrescanJob {
    const MacFlatGuiNode*         nodes;
    uint8_t*                      vis_mask;
    uint32_t                      count;
    const MacGuiCollectCallbacks* cb;
};

static void mac_subtree_prescan_worker(void* ctx_p, uint32_t widx, uint32_t nw) {
    auto* job = static_cast<MacSubtreePrescanJob*>(ctx_p);
    const uint32_t n     = job->count;
    const uint32_t begin = static_cast<uint32_t>((static_cast<uint64_t>(n) * widx) / nw);
    const uint32_t end   = static_cast<uint32_t>((static_cast<uint64_t>(n) * (widx + 1u)) / nw);
    if (begin < end) {
        mac_prescan_subtree_slice(job->nodes, job->vis_mask, begin, end, *job->cb);
    }
}

static void mac_live_subtree_prescan_dispatch(
    const MacFlatGuiNode*         nodes,
    uint8_t*                      vis_mask,
    uint32_t                      count,
    const MacGuiCollectCallbacks& cb,
    void*)
{
    MacSubtreePrescanJob job{ nodes, vis_mask, count, &cb };
    const uint32_t want_w = (count >= 2048u) ? g_mr.pool.total_threads() : 4u;
    g_mr.pool.run_parallel(&mac_subtree_prescan_worker, &job, want_w);
}

static inline void mac_recompute_cluster_bounds(MacIconCluster& c, MacHotClusterBox& b) noexcept {
    if (c.count == 1) {
        c.bx = c.entries[0].x;
        c.by = c.entries[0].y;
        c.bw = c.entries[0].w;
        c.bh = c.entries[0].h;
    } else {
        float max_w  = 0.0f;
        float sum_h  = 0.0f;
        float sum_cx = 0.0f;
        float sum_cy = 0.0f;
        for (int32_t i = 0; i < c.count; ++i) {
            const auto& e = c.entries[i];
            sum_h += e.h;
            if (e.w > max_w) {
                max_w = e.w;
            }
            sum_cx += e.x + e.w * 0.5f;
            sum_cy += e.y + e.h * 0.5f;
        }
        const float nf = static_cast<float>(c.count);
        c.bx = (sum_cx / nf) - max_w * 0.5f;
        c.by = (sum_cy / nf) - sum_h * 0.5f;
        c.bw = max_w;
        c.bh = sum_h;
    }
    b.x0    = c.bx;
    b.y0    = c.by;
    b.x1    = c.bx + c.bw;
    b.y1    = c.by + c.bh;
    b.count = c.count;
}

// ============================================================================
// Live Detour Functions (AAPCS64)
// ============================================================================

void detour_c2d_dtor(void* self) {
    if (self != nullptr && g_mr.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        mac_mirror_invalidate_node(g_mr.sibling_mirrors, self, false, true);
    }
    g_mr.orig_c2d_dtor(self);
}

void detour_c2d_unlink(void* self) {
    if (self != nullptr && g_mr.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        mac_mirror_invalidate_node(g_mr.sibling_mirrors, self, false, false);
    }
    g_mr.orig_c2d_unlink(self);
}

void detour_c2d_attach_back(void* self, void* parent) {
    if (g_mr.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        if (self != nullptr) {
            mac_mirror_invalidate_node(g_mr.sibling_mirrors, self, false, false);
        }
        if (parent != nullptr) {
            mac_mirror_invalidate_node(g_mr.sibling_mirrors, parent, true, false);
        }
    }
    g_mr.orig_c2d_attach_back(self, parent);
}

void detour_c2d_attach_front(void* self, void* parent) {
    if (g_mr.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        if (self != nullptr) {
            mac_mirror_invalidate_node(g_mr.sibling_mirrors, self, false, false);
        }
        if (parent != nullptr) {
            mac_mirror_invalidate_node(g_mr.sibling_mirrors, parent, true, false);
        }
    }
    g_mr.orig_c2d_attach_frt(self, parent);
}

void detour_c2d_insert_after(void* self, void* prev) {
    if (g_mr.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        if (self != nullptr) {
            mac_mirror_invalidate_node(g_mr.sibling_mirrors, self, false, false);
        }
        if (prev != nullptr) {
            void* const target_parent = *reinterpret_cast<void**>(static_cast<uint8_t*>(prev) + 0x88u);
            if (target_parent != nullptr) {
                mac_mirror_invalidate_node(g_mr.sibling_mirrors, target_parent, true, false);
            }
        }
    }
    g_mr.orig_c2d_ins_after(self, prev);
}

void detour_collect_render_objects(
    void*          gui_gfx,
    const float*   parent_mat,
    void*          first_node,
    const int32_t* clip_rect,
    void*          out_render,
    void*          out_hover,
    void*          out_extra)
{
    ++g_mr.gui_collect_calls;
    if (!first_node || !gui_gfx || !parent_mat) {
        return;
    }
    MacGuiCollectMetrics m{};
    mac_collect_render_objects_core(
        static_cast<uint8_t*>(gui_gfx),
        parent_mat,
        static_cast<uint8_t*>(first_node),
        clip_rect,
        out_render,
        out_hover,
        out_extra,
        g_mr.gui_cb,
        &m,
        g_mr.enable_gui_tree ? &g_mr.sibling_mirrors : nullptr);
    g_mr.gui_nodes_visited += m.nodes_visited;
    g_mr.gui_nodes_skipped += m.nodes_skipped;
    g_mr.gui_nodes_emitted += m.nodes_emitted;
}

void detour_cull_icons(void* mgr) {
    ++g_mr.cull_icons_calls;
    if (!mgr) {
        g_mr.orig_cull_icons(mgr);
        return;
    }
    const uint8_t dbg_wireframe = *reinterpret_cast<const uint8_t*>(
        g_mr.exe_base + render_rva::kGlobalCullDebugFlag);
    if (dbg_wireframe != 0u) {
        g_mr.orig_cull_icons(mgr);
        return;
    }

    auto* const base      = static_cast<uint8_t*>(mgr);
    auto* const* icons    = *reinterpret_cast<uint8_t* const* const*>(base + 0x38u);
    const int32_t count   = *reinterpret_cast<const int32_t*>(base + 0x44u);
    if (count <= 0 || icons == nullptr) {
        return;
    }

    MacCullIconsMetrics m{};
    mac_cull_icons_core(icons, count, g_mr.cull_scratch, g_mr.cull_cb, &m);
    g_mr.cull_icons_scanned     += m.icons_scanned;
    g_mr.cull_gal_skipped       += m.gal_icons_skipped;
    g_mr.cull_clusters_applied  += m.clusters_applied;
    g_mr.cull_singletons_elided += m.singletons_elided;
}

void detour_map_icon_mgr_update(void* mgr) {
    ++g_mr.icon_mgr_calls;
    const int64_t now = static_cast<int64_t>(mac_cntvct_now());
    const MacPaceDecision dec = mac_eval_live_pace(now);

    if (dec.is_minimized) {
        ++g_mr.icon_mgr_min_skipped;
        return;
    }

    if (g_mr.enable_render_pace && g_mr.fast_hz >= 0 && dec.should_pace_ff && !dec.force_immediate) {
        if (g_mr.fast_hz == 0 ||
            (g_mr.pace_state.last_icon_update_tick != 0 &&
             (now - g_mr.pace_state.last_icon_update_tick) < g_mr.icon_interval_ticks)) {
            ++g_mr.icon_mgr_ff_skipped;
            return;
        }
    }

    g_mr.orig_map_icon_update(mgr);
    g_mr.pace_state.last_icon_update_tick = static_cast<int64_t>(mac_cntvct_now());
}

void detour_update_gal_obj_icons(void* mgr) {
    ++g_mr.gal_icons_calls;
    if (mgr != nullptr) {
        auto* const idler = *reinterpret_cast<const uint8_t* const*>(
            g_mr.exe_base + render_rva::kGlobalInGameIdlerPtr);
        if (idler != nullptr) {
            const int32_t viewed_sys = *reinterpret_cast<const int32_t*>(
                idler + render_rva::kOffIdlerViewedSys);
            const int32_t gal_count = *reinterpret_cast<const int32_t*>(
                static_cast<const uint8_t*>(mgr) + 0xecu);
            if (viewed_sys != -1 && gal_count == 0) {
                ++g_mr.gal_icons_sysview_skip;
                return;
            }
        }
    }
    g_mr.orig_update_gal_ic(mgr);
}

void detour_update_gal_icon_array(void* gal_icons_p, void* pool_p, void* all_icons_p) {
    if (!gal_icons_p || !pool_p || !all_icons_p) {
        g_mr.orig_update_gal_arr(gal_icons_p, pool_p, all_icons_p);
        return;
    }

    auto* const gal_arr  = static_cast<uint8_t*>(gal_icons_p);
    auto* const pool_arr = static_cast<uint8_t*>(pool_p);
    auto* const all_arr  = static_cast<uint8_t*>(all_icons_p);
    auto* const mgr      = gal_arr - 0xd8u;

    // Sanity check: must be CMapIconManager::gal_icons (+0xd8), pool (+0xf0), all_icons (+0x30)
    if (pool_arr != mgr + 0xf0u || all_arr != mgr + 0x30u) {
        g_mr.orig_update_gal_arr(gal_icons_p, pool_p, all_icons_p);
        return;
    }

    auto* const idler = *reinterpret_cast<const uint8_t* const*>(
        g_mr.exe_base + render_rva::kGlobalInGameIdlerPtr);
    const int32_t viewed_sys = idler
        ? *reinterpret_cast<const int32_t*>(idler + render_rva::kOffIdlerViewedSys)
        : -1;

    int32_t gal_count = *reinterpret_cast<int32_t*>(gal_arr + 0x14u);
    auto**  gal_data  = *reinterpret_cast<void***>(gal_arr + 0x08u);

    // Phase 1A: Solar-System Entry fast O(N) bulk prune (kills O(N^2) freeze on system entry)
    if (viewed_sys != -1) {
        if (gal_count > 0 && gal_data != nullptr) {
            for (int32_t i = gal_count - 1; i >= 0; --i) {
                void* icon = gal_data[i];
                if (!icon) continue;
                auto* const vt = *reinterpret_cast<uintptr_t**>(icon);
                using HideFn = void (*)(void*);
                reinterpret_cast<HideFn>(vt[0x60 / 8])(icon);
                const int32_t psz = *reinterpret_cast<const int32_t*>(pool_arr + 0x14u);
                g_mr.fn_carray_insert_at(pool_p, psz, &icon);
            }
            *reinterpret_cast<int32_t*>(gal_arr + 0x14u) = 0;

            const int32_t all_cnt = *reinterpret_cast<int32_t*>(all_arr + 0x14u);
            auto** const all_data = *reinterpret_cast<void***>(all_arr + 0x08u);
            if (all_cnt > 0 && all_data != nullptr) {
                const int32_t new_cnt = mac_compact_ptrs_by_vtable(
                    all_data, all_cnt, g_mr.exe_base + render_rva::kVtblGalObjMapIcon);
                *reinterpret_cast<int32_t*>(all_arr + 0x14u) = new_cnt;
            }
            ++g_mr.gal_arr_sys_bulk_prunes;
        }
        return;
    }

    // Phase 1B: Galaxy View prune (O(N) batch compaction of all_icons)
    if (gal_count > 0 && gal_data != nullptr) {
        g_mr.gal_removed_scratch.clear();
        for (int32_t i = gal_count - 1; i >= 0; --i) {
            void* icon = gal_data[i];
            if (!icon) continue;
            auto* const vt = *reinterpret_cast<uintptr_t**>(icon);
            using ShouldRemoveFn = uint8_t (*)(void*);
            if (reinterpret_cast<ShouldRemoveFn>(vt[0x28 / 8])(icon) != 0u) {
                using HideFn = void (*)(void*);
                reinterpret_cast<HideFn>(vt[0x60 / 8])(icon);
                const int32_t psz = *reinterpret_cast<const int32_t*>(pool_arr + 0x14u);
                g_mr.fn_carray_insert_at(pool_p, psz, &icon);
                g_mr.gal_removed_scratch.push_back(icon);
                gal_data[i] = gal_data[gal_count - 1];
                --gal_count;
                *reinterpret_cast<int32_t*>(gal_arr + 0x14u) = gal_count;
            }
        }

        if (!g_mr.gal_removed_scratch.empty()) {
            const int32_t all_cnt = *reinterpret_cast<int32_t*>(all_arr + 0x14u);
            auto** const all_data = *reinterpret_cast<void***>(all_arr + 0x08u);
            if (all_cnt > 0 && all_data != nullptr) {
                if (g_mr.gal_removed_scratch.size() > 1u) {
                    std::sort(g_mr.gal_removed_scratch.begin(), g_mr.gal_removed_scratch.end());
                }
                const int32_t new_cnt = mac_compact_ptrs_by_sorted_set(
                    all_data,
                    all_cnt,
                    g_mr.gal_removed_scratch.data(),
                    g_mr.gal_removed_scratch.size());
                *reinterpret_cast<int32_t*>(all_arr + 0x14u) = new_cnt;
            }
        }
    }

    if (gal_count <= 0 || gal_data == nullptr) {
        return;
    }

    // Phase 2: Off-screen viewport gating using CMapIconManager screen grid
    const bool grid_active    = (*reinterpret_cast<const int32_t*>(mgr + 0x26cu) != 0);
    const int32_t grid_size   = *reinterpret_cast<const int32_t*>(mgr + 0x270u);
    const auto* grid_cells    = *reinterpret_cast<const uint8_t* const*>(mgr + 0x260u);
    const float gal_map_scale = *reinterpret_cast<const float*>(
        g_mr.exe_base + render_rva::kGlobalGalMapScale);

    g_mr.gal_active_scratch.clear();
    if (g_mr.gal_active_scratch.capacity() < static_cast<size_t>(gal_count)) {
        g_mr.gal_active_scratch.reserve(static_cast<size_t>(gal_count));
    }

    uint64_t offscreen_cnt = 0;
    for (int32_t i = 0; i < gal_count; ++i) {
        auto* const icon = static_cast<uint8_t*>(gal_data[i]);
        if (!icon) continue;
        const auto* pos = reinterpret_cast<const float*>(icon + 0x50u);
        const bool pos_uninit = (pos[0] == 0.0f && pos[1] == 0.0f && pos[2] == 0.0f);
        if (!grid_active || !grid_cells || grid_size <= 0 || pos_uninit ||
            mac_is_pos_on_screen_grid(grid_cells, grid_size, gal_map_scale, pos)) {
            g_mr.gal_active_scratch.push_back(icon);
        } else {
            // Set force_full_update so frame 1 back on-screen updates immediately
            icon[0xbb3u] = 1u;
            ++offscreen_cnt;
        }
    }

    g_mr.gal_arr_offscreen_skip += offscreen_cnt;
    const int32_t active_cnt = static_cast<int32_t>(g_mr.gal_active_scratch.size());
    g_mr.gal_arr_onscreen_run += static_cast<uint64_t>(active_cnt);
    if (active_cnt <= 0) {
        return;
    }

    // Run engine's SPdxParallelFor (0x01dcf818) ONLY on compact on-screen icons
    struct TempPdxArray {
        uint64_t vtable_pad;
        void**   data;
        int32_t  cap;
        int32_t  size;
    };
    TempPdxArray temp_arr{};
    temp_arr.vtable_pad = *reinterpret_cast<const uint64_t*>(gal_arr);
    temp_arr.data       = g_mr.gal_active_scratch.data();
    temp_arr.cap        = active_cnt;
    temp_arr.size       = active_cnt;

    TaskPoolPair pool_pair = g_mr.fn_task_pool_pair();
    uint8_t desc[0x30]{};
    g_mr.fn_pfor_desc_init(desc, 0, active_cnt, 1, -1, &pool_pair);

    struct GalPForCtx {
        uint64_t    line_pair;
        const char* file;
        const char* func;
        void*       arr;
    };
    GalPForCtx pfor_ctx{
        *reinterpret_cast<const uint64_t*>(g_mr.exe_base + render_rva::kGlobalGalPForLinePair),
        reinterpret_cast<const char*>(g_mr.exe_base + render_rva::kStrMapIconsCpp),
        reinterpret_cast<const char*>(g_mr.exe_base + render_rva::kStrUpdateIcons),
        &temp_arr
    };
    void* const pdx_pool = *reinterpret_cast<void* const*>(desc);
    g_mr.fn_gal_icon_pfor(desc, &pfor_ctx.arr, pdx_pool, 0ULL, 0x100000000ULL, &pfor_ctx);

    // Run serial vt[+0x20] ONLY on compact on-screen icons with byte[+0x84] != 0
    for (int32_t i = 0; i < active_cnt; ++i) {
        auto* const icon = static_cast<uint8_t*>(g_mr.gal_active_scratch[static_cast<size_t>(i)]);
        if (icon[0x84u] != 0u) {
            auto* const vt = *reinterpret_cast<uintptr_t**>(icon);
            using UpdateMainFn = void (*)(void*);
            reinterpret_cast<UpdateMainFn>(vt[0x20 / 8])(icon);
        }
    }
}

void detour_gui_handle_input(void* gui, void* mouse, void* arg3, void* events) {
    ++g_mr.handle_input_calls;
    const int32_t evt_count = events
        ? *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(events) + 0x18u)
        : 0;

    if (evt_count > 0) {
        const int64_t now = static_cast<int64_t>(mac_cntvct_now());
        g_mr.pace_state.input_grace_until_tick = now + g_mr.pace_state.grace_ticks;
        g_mr.pregate_cache_ticks               = 0;
        g_mr.pregate_cached_allow              = true;
        ++g_mr.handle_input_evt_wakes;

        if (g_mr.enable_smooth_interact) {
            double cx = 0.0;
            double cy = 0.0;
            const bool got_pt = mac_cocoa_focused_or_cursor_inside(&cx, &cy);
            const bool cursor_same =
                got_pt && g_mr.evt_cursor_initialized &&
                (std::fabs(cx - g_mr.last_evt_cursor_x) < 0.5) &&
                (std::fabs(cy - g_mr.last_evt_cursor_y) < 0.5);
            if (evt_count > 1 || cursor_same || !g_mr.evt_cursor_initialized || !got_pt) {
                const int64_t target = now + g_mr.cam_input_grace_ticks;
                if (target > g_mr.cam_input_until_tick) {
                    g_mr.cam_input_until_tick = target;
                }
            }
            if (got_pt) {
                g_mr.last_evt_cursor_x      = cx;
                g_mr.last_evt_cursor_y      = cy;
                g_mr.evt_cursor_initialized = true;
            }
        }
    } else if (gui != nullptr) {
        auto* const g = static_cast<uint8_t*>(gui);
        const int64_t now = static_cast<int64_t>(mac_cntvct_now());
        const bool minimized = !mac_read_window_active(now);
        if (minimized) {
            *reinterpret_cast<uint64_t*>(g + 0x160u) = 0u;
            *reinterpret_cast<uint32_t*>(g + 0x17cu) = 0u;
            g[0x1d0u] = 0u;
            g[0x218u] = 0u;
            ++g_mr.handle_input_min_skip;
            return;
        }

        const bool has_hover_or_focus =
            (*reinterpret_cast<const uint64_t*>(g + 0x160u) != 0u) ||
            (*reinterpret_cast<const uint32_t*>(g + 0x17cu) != 0u) ||
            (*reinterpret_cast<const uint64_t*>(g + 0x1d8u) != 0u);

        if (g_mr.in_midtick_frame) {
            if (!has_hover_or_focus) {
                g[0x1d0u] = 0u;
                g[0x218u] = 0u;
                ++g_mr.handle_input_mid_skip;
                return;
            }
        } else if (g_mr.enable_render_pace && g_mr.fast_hz >= 0) {
            const MacPaceDecision dec = mac_eval_live_pace(now);
            if (dec.should_pace_ff &&
                (g_mr.fast_hz == 0 ||
                 (now - g_mr.pace_state.last_rendered_tick) < g_mr.pace_interval_ticks)) {
                g[0x1d0u] = 0u;
                g[0x218u] = 0u;
                ++g_mr.handle_input_ff_skip;
                return;
            }
        }
    }
    g_mr.orig_gui_handle_in(gui, mouse, arg3, events);
}

// S6R8: AppleMetalOpenGLRenderer Dynamic Stream VBO Orphaning (0x029e98c4)
// Paradox's macOS OpenGL 4.1 backend allocates every VBO as GL_STATIC_DRAW (0x88E4)
// and updates dynamic sprite/beam/particle/ship-UI batches via in-place glBufferSubDataARB
// starting at offset 0 without orphaning. On AppleMetalOpenGLRenderer, calling
// glBufferSubData on a buffer referenced by an active MTLRenderCommandEncoder forces
// GLDContextRec::flushResource -> flushContext -> submitCommandBuffer (~57.6% of the
// entire Main Thread inside a 6,300-ship 3D solar-system battle!).
// Replacing the offset-0 upload with glBufferDataARB(..., GL_STREAM_DRAW = 0x88E0)
// orphans the in-flight GLRResource onto a lock-free Metal ring slice with zero flush,
// then delegates to orig_gfx_update_vb(..., num_chunks=0) to preserve exact VAO state tracking.
void detour_gfx_opengl_update_vb(
    void*              gfx,
    uint32_t*          vb,
    const void* const* chunks,
    const uint32_t*    counts,
    int32_t            num_chunks,
    uint64_t           x5,
    uint64_t           x6)
{
    if (g_mr.enable_vbo_orphan &&
        gfx != nullptr && vb != nullptr && vb[2] != 0u &&
        chunks != nullptr && counts != nullptr && num_chunks >= 1)
    {
        const auto fn_bind = *reinterpret_cast<const GlBindBufferArbFn*>(
            g_mr.exe_base + render_rva::kGlobalGlBindBufferPtr);
        const auto fn_data = *reinterpret_cast<const GlBufferDataArbFn*>(
            g_mr.exe_base + render_rva::kGlobalGlBufferDataPtr);
        const auto fn_sub  = *reinterpret_cast<const GlBufferSubDataArbFn*>(
            g_mr.exe_base + render_rva::kGlobalGlBufferSubPtr);

        if (fn_bind != nullptr && fn_data != nullptr) {
            const size_t stride = static_cast<size_t>(vb[0]);
            size_t total_bytes = 0u;
            bool all_ptrs_ok = true;
            for (int32_t i = 0; i < num_chunks; ++i) {
                const size_t cbytes = static_cast<size_t>(counts[i]) * stride;
                if (cbytes > 0u && chunks[i] == nullptr) {
                    all_ptrs_ok = false;
                    break;
                }
                total_bytes += cbytes;
            }

            if (all_ptrs_ok && total_bytes > 0u) {
                constexpr uint32_t kGL_ARRAY_BUFFER = 0x8892u;
                constexpr uint32_t kGL_STREAM_DRAW  = 0x88E0u;

                fn_bind(kGL_ARRAY_BUFFER, vb[2]);
                if (num_chunks == 1) {
                    fn_data(kGL_ARRAY_BUFFER, static_cast<intptr_t>(total_bytes), chunks[0], kGL_STREAM_DRAW);
                    ++g_mr.vbo_orphan_uploads;
                    g_mr.vbo_orphan_bytes += total_bytes;
                    // num_chunks=0 skips original glBufferSubData loop (0x029e990c: cmp w22, #1; b.lt)
                    // while executing 100% of original VAO attrib cleanup & [x23+0x168]=1 dirty flag.
                    g_mr.orig_gfx_update_vb(gfx, vb, chunks, counts, 0, x5, x6);
                    return;
                }
                if (fn_sub != nullptr) {
                    fn_data(kGL_ARRAY_BUFFER, static_cast<intptr_t>(total_bytes), nullptr, kGL_STREAM_DRAW);
                    intptr_t off = 0;
                    for (int32_t i = 0; i < num_chunks; ++i) {
                        const intptr_t csz = static_cast<intptr_t>(static_cast<size_t>(counts[i]) * stride);
                        if (csz > 0) {
                            fn_sub(kGL_ARRAY_BUFFER, off, csz, chunks[i]);
                            off += csz;
                        }
                    }
                    ++g_mr.vbo_orphan_uploads;
                    g_mr.vbo_orphan_bytes += total_bytes;
                    g_mr.orig_gfx_update_vb(gfx, vb, chunks, counts, 0, x5, x6);
                    return;
                }
            } else if (all_ptrs_ok && total_bytes == 0u) {
                g_mr.orig_gfx_update_vb(gfx, vb, chunks, counts, 0, x5, x6);
                return;
            }
        }
    }

    ++g_mr.vbo_fallback_uploads;
    g_mr.orig_gfx_update_vb(gfx, vb, chunks, counts, num_chunks, x5, x6);
}

void detour_app_update_one_frame(void* app, uint8_t b_outer_loop) {
    const bool in_midtick = (b_outer_loop == 0u) && mac_is_true_midtick_render();

    if (in_midtick) {
        ++g_mr.midtick_frames_seen;
        const int64_t now = static_cast<int64_t>(mac_cntvct_now());
        const MacPaceDecision dec = mac_eval_live_pace(now);
        if (dec.is_minimized) {
            ++g_mr.midtick_min_skipped;
            return;
        }
        if (g_mr.fast_hz >= 0 && dec.should_pace_ff) {
            if (g_mr.fast_hz == 0 ||
                (now - g_mr.pace_state.last_rendered_tick) < g_mr.pace_interval_ticks) {
                ++g_mr.midtick_ff_skipped;
                return;
            }
        }
    }

    const bool prev_mid = g_mr.in_midtick_frame;
    if (in_midtick) {
        g_mr.in_midtick_frame = true;
    }
    g_mr.orig_update_frame(app, b_outer_loop);
    g_mr.in_midtick_frame = prev_mid;
}

void detour_ingame_idler_render(void* idler, uint8_t b_allow_throttle) {
    ++g_mr.outer_renders_seen;
    const int64_t now = static_cast<int64_t>(mac_cntvct_now());
    const MacPaceDecision dec = mac_eval_live_pace(now);

    bool is_min_skip = false;
    if (mac_should_skip_outer_render(
            dec,
            now,
            g_mr.pace_state.last_rendered_tick,
            g_mr.fast_hz,
            g_mr.pace_interval_ticks,
            g_mr.min_drain_interval_ticks,
            g_mr.ff_drain_interval_ticks,
            &is_min_skip)) {
        if (is_min_skip) {
            ++g_mr.outer_min_skipped;
        } else {
            ++g_mr.outer_ff_skipped;
        }
        return;
    }

    if (dec.is_minimized) {
        ++g_mr.outer_min_drains;
    }

    const bool prev_outer = g_mr.in_outer_render;
    g_mr.in_outer_render  = true;
    const uint8_t eff_throttle =
        (dec.is_minimized || (g_mr.fast_hz == 0 && dec.should_pace_ff)) ? 0u : b_allow_throttle;
    g_mr.orig_ingame_render(idler, eff_throttle);
    g_mr.in_outer_render  = prev_outer;
    g_mr.pace_state.last_rendered_tick = static_cast<int64_t>(mac_cntvct_now());
    ++g_mr.rendered_since_tick;
}

uint8_t detour_update_tick_speed(void* idler_p, float dt) {
    if (!g_mr.enable_smooth_interact || idler_p == nullptr) {
        return g_mr.orig_update_tick_spd(idler_p, dt);
    }

    auto* const idler = static_cast<const uint8_t*>(idler_p);
    auto* const gs = *reinterpret_cast<const uint8_t* const*>(
        g_mr.exe_base + render_rva::kGlobalGameStatePtr);
    const int32_t num_players = gs
        ? *reinterpret_cast<const int32_t*>(gs + render_rva::kOffGameStateNumPlayers)
        : 1;
    const uint32_t cur_subtick = gs
        ? static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(gs + render_rva::kOffGameStateSubTick))
        : 0u;
    const bool upcoming_is_day_tick = (gs != nullptr) && ((cur_subtick % 10u) == 9u);

    const int64_t t_start = static_cast<int64_t>(mac_cntvct_now());
    if (t_start < g_mr.smooth_until_tick) {
        if (mac_smooth_budget_should_defer(
                t_start,
                g_mr.smooth_until_tick,
                g_mr.smooth_frame_period_ticks,
                g_mr.smooth_tick_budget_ticks,
                (num_players <= 1),
                mac_read_window_active(t_start),
                idler[render_rva::kOffIdlerGamePaused],
                *reinterpret_cast<const int32_t*>(idler + render_rva::kOffIdlerGameSpeed),
                idler[render_rva::kOffIdlerInMidTick],
                upcoming_is_day_tick,
                &g_mr.smooth_budget_win_active,
                &g_mr.smooth_budget_win_start_tick,
                &g_mr.smooth_sim_used_ticks,
                &g_mr.smooth_ticks_in_window,
                g_mr.enable_render_pace ? g_mr.rendered_since_tick : 1u,
                g_mr.smooth_est_subtick_ticks,
                g_mr.smooth_last_day_tick_ticks)) {
            ++g_mr.smooth_ticks_deferred;
            return 0u;
        }
    } else {
        g_mr.smooth_budget_win_active = false;
        g_mr.smooth_sim_used_ticks    = 0;
        g_mr.smooth_ticks_in_window   = 0u;
    }

    const uint8_t ran = g_mr.orig_update_tick_spd(idler_p, dt);
    if (ran != 0u) {
        const int64_t t_end   = static_cast<int64_t>(mac_cntvct_now());
        const int64_t tick_dt = (t_end > t_start) ? (t_end - t_start) : 0;
        mac_smooth_budget_record_tick(
            t_start,
            tick_dt,
            upcoming_is_day_tick,
            &g_mr.smooth_budget_win_active,
            &g_mr.smooth_budget_win_start_tick,
            &g_mr.smooth_sim_used_ticks,
            &g_mr.smooth_ticks_in_window,
            &g_mr.smooth_est_subtick_ticks,
            &g_mr.smooth_last_day_tick_ticks);
        g_mr.last_tick_ticks     = t_end;
        g_mr.rendered_since_tick = 0u;
    }
    return ran;
}

} // namespace

// ============================================================================
// Pure Testable Core Implementations & App Nap Token API
// ============================================================================

void* mac_acquire_app_nap_token(const char* reason) noexcept {
#if defined(__APPLE__)
    void* pool = objc_autoreleasePoolPush();
    void* result = nullptr;
    Class proc_cls = objc_getClass("NSProcessInfo");
    Class str_cls  = objc_getClass("NSString");
    if (proc_cls && str_cls) {
        id proc_info = reinterpret_cast<id (*)(Class, SEL)>(&objc_msgSend)(
            proc_cls, sel_registerName("processInfo"));
        id ns_reason = reinterpret_cast<id (*)(Class, SEL, const char*)>(&objc_msgSend)(
            str_cls,
            sel_registerName("stringWithUTF8String:"),
            (reason && reason[0] != '\0') ? reason : "TrueMultiThreadingStellaris");
        if (proc_info && ns_reason) {
            // NSActivityUserInitiatedAllowingIdleSystemSleep = 0x00FFFFFFULL
            constexpr uint64_t kNsActivityUserInitiatedAllowingIdleSystemSleep = 0x00FFFFFFULL;
            id token = reinterpret_cast<id (*)(id, SEL, uint64_t, id)>(&objc_msgSend)(
                proc_info,
                sel_registerName("beginActivityWithOptions:reason:"),
                kNsActivityUserInitiatedAllowingIdleSystemSleep,
                ns_reason);
            if (token) {
                reinterpret_cast<id (*)(id, SEL)>(&objc_msgSend)(
                    token, sel_registerName("retain"));
                result = static_cast<void*>(token);
            }
        }
    }
    objc_autoreleasePoolPop(pool);
    return result;
#else
    (void)reason;
    return nullptr;
#endif
}

void mac_release_app_nap_token(void* token) noexcept {
#if defined(__APPLE__)
    if (!token) return;
    void* pool = objc_autoreleasePoolPush();
    Class proc_cls = objc_getClass("NSProcessInfo");
    if (proc_cls) {
        id proc_info = reinterpret_cast<id (*)(Class, SEL)>(&objc_msgSend)(
            proc_cls, sel_registerName("processInfo"));
        if (proc_info) {
            reinterpret_cast<void (*)(id, SEL, id)>(&objc_msgSend)(
                proc_info, sel_registerName("endActivity:"), static_cast<id>(token));
        }
    }
    reinterpret_cast<void (*)(id, SEL)>(&objc_msgSend)(
        static_cast<id>(token), sel_registerName("release"));
    objc_autoreleasePoolPop(pool);
#else
    (void)token;
#endif
}

bool mac_should_allow_midtick_render() {
    if (!g_mr.enabled || !g_mr.enable_render_pace || g_mr.exe_base == 0u || g_mr.in_outer_render) {
        return true;
    }
    const int64_t now = static_cast<int64_t>(mac_cntvct_now());
    if (!g_mr.pregate_cached_allow &&
        g_mr.pregate_cache_ticks != 0 &&
        (now - g_mr.pregate_cache_ticks) < g_mr.pregate_ttl_ticks) {
        ++g_mr.midtick_pregate_skips;
        return false;
    }
    g_mr.pregate_cache_ticks = now;

    const MacPaceDecision dec = mac_eval_live_pace(now);
    if (dec.is_minimized) {
        g_mr.pregate_cached_allow = false;
        ++g_mr.midtick_pregate_skips;
        return false;
    }
    if (g_mr.fast_hz >= 0 && dec.should_pace_ff) {
        if (g_mr.fast_hz == 0 ||
            (now - g_mr.pace_state.last_rendered_tick) < g_mr.pace_interval_ticks) {
            g_mr.pregate_cached_allow = false;
            ++g_mr.midtick_pregate_skips;
            return false;
        }
    }
    g_mr.pregate_cached_allow = true;
    return true;
}

void mac_mirror_invalidate_node(
    MacSiblingMirrorTable& tbl,
    void*                  node_ptr,
    bool                   is_direct_parent_arg,
    bool                   destroy_node) noexcept
{
    if (!node_ptr || tbl.active_count.load(std::memory_order_relaxed) == 0u) {
        return;
    }

    auto* cur = static_cast<uint8_t*>(node_ptr);
    const bool has_subtree = (tbl.subtree_active_count.load(std::memory_order_relaxed) > 0u);
    const uint32_t max_hops = has_subtree ? (kMacSubtreeMaxDepth + 1u) : 1u;

    for (uint32_t hop = 0u; hop <= max_hops && cur != nullptr; ++hop) {
        for (size_t k = 0; k < kMacMaxSiblingMirrors; ++k) {
            if (tbl.parents[k] == cur) {
                const bool is_direct =
                    (hop == 0u && (is_direct_parent_arg || destroy_node)) ||
                    (hop == 1u && !is_direct_parent_arg);
                if (is_direct) {
                    tbl.dirty_epoch[k].fetch_add(1u, std::memory_order_relaxed);
                }
                tbl.subtree_dirty_epoch[k].fetch_add(1u, std::memory_order_relaxed);
                if (destroy_node && hop == 0u) {
                    tbl.parents[k]             = nullptr;
                    tbl.slots[k].parent        = nullptr;
                    tbl.slots[k].valid         = false;
                    tbl.slots[k].subtree_valid = false;
                    tbl.slots[k].siblings.clear();
                    tbl.slots[k].sub_nodes.clear();
                    mac_recount_active_mirrors(tbl);
                }
                if (!has_subtree) {
                    return;
                }
                break;
            }
        }
        cur = *reinterpret_cast<uint8_t**>(cur + 0x88u);
    }
}

bool mac_build_subtree_snapshot(
    uint8_t*                     first_node,
    std::vector<MacFlatGuiNode>& out_nodes,
    uint32_t                     max_nodes,
    uint32_t                     max_depth)
{
    if (!first_node || max_depth < 2u || max_depth > 32u) {
        return false;
    }
    out_nodes.clear();

    struct BuildFrame {
        uint8_t* cur_node;
        int32_t  node_idx;
        int32_t  parent_idx;
    };
    BuildFrame stack[36];
    uint32_t sp = 0u;
    stack[sp++] = { first_node, -1, -1 };

    while (sp > 0u) {
        auto& top = stack[sp - 1u];
        uint8_t* const n = top.cur_node;
        if (!n) {
            if (top.node_idx >= 0) {
                out_nodes[static_cast<size_t>(top.node_idx)].subtree_end =
                    static_cast<uint32_t>(out_nodes.size());
            }
            --sp;
            continue;
        }
        if (out_nodes.size() >= max_nodes) {
            out_nodes.clear();
            return false;
        }

        top.cur_node = *reinterpret_cast<uint8_t**>(n + 0x70u);

        const uint32_t my_idx = static_cast<uint32_t>(out_nodes.size());
        out_nodes.push_back({ n, my_idx + 1u, top.parent_idx });

        uint8_t* const child = *reinterpret_cast<uint8_t**>(n + 0x78u);
        if (child != nullptr) {
            if (sp >= max_depth) {
                out_nodes.clear();
                return false;
            }
            stack[sp++] = { child, static_cast<int32_t>(my_idx), static_cast<int32_t>(my_idx) };
        }
    }

    return !out_nodes.empty();
}

void mac_prescan_subtree_slice(
    const MacFlatGuiNode*         nodes,
    uint8_t*                      vis_mask,
    uint32_t                      begin,
    uint32_t                      end,
    const MacGuiCollectCallbacks& cb)
{
    const uintptr_t fn_vis   = cb.fn_is_visible;
    const uintptr_t fn_cvis  = cb.fn_children_vis;
    const uintptr_t fn_cret1 = cb.fn_children_ret1;

    for (uint32_t i = begin; i < end; ++i) {
        if (i + 16u < end) {
            const uint8_t* p = nodes[i + 16u].node;
            __builtin_prefetch(p,         0, 3);
            __builtin_prefetch(p + 0x80u, 0, 3);
        }

        const uint8_t* const node = nodes[i].node;
        const auto* const vt      = *reinterpret_cast<const uintptr_t* const*>(node);

        uint8_t mask = 0u;
        const uintptr_t f_v = vt[0x80 / 8];
        if (f_v == fn_vis && fn_vis != 0u) {
            if (node[0xb1] != 0u) mask |= 0x01u;
        } else {
            mask |= 0x04u;
        }

        if (*reinterpret_cast<const uint8_t* const*>(node + 0x78u) != nullptr) {
            const uintptr_t f_c = vt[0x2c0 / 8];
            if (f_c == fn_cvis && fn_cvis != 0u) {
                if (node[0xf8] != 0u) mask |= 0x02u;
            } else if (f_c == fn_cret1 && fn_cret1 != 0u) {
                mask |= 0x02u;
            } else {
                mask |= 0x08u;
            }
        }
        vis_mask[i] = mask;
    }
}

void mac_prescan_siblings_slice(
    uint8_t* const*               siblings,
    uint8_t*                      vis_mask,
    uint32_t                      begin,
    uint32_t                      end,
    const MacGuiCollectCallbacks& cb)
{
    const uintptr_t fn_vis   = cb.fn_is_visible;
    const uintptr_t fn_cvis  = cb.fn_children_vis;
    const uintptr_t fn_cret1 = cb.fn_children_ret1;

    for (uint32_t i = begin; i < end; ++i) {
        if (i + 16u < end) {
            const uint8_t* p = siblings[i + 16u];
            __builtin_prefetch(p,         0, 3);
            __builtin_prefetch(p + 0x80u, 0, 3);
        }

        const uint8_t* const node = siblings[i];
        const auto* const vt      = *reinterpret_cast<const uintptr_t* const*>(node);

        uint8_t mask = 0u;
        const uintptr_t f_v = vt[0x80 / 8];
        if (f_v == fn_vis && fn_vis != 0u) {
            if (node[0xb1] != 0u) mask |= 0x01u;
        } else {
            mask |= 0x04u;
        }

        if (*reinterpret_cast<const uint8_t* const*>(node + 0x78u) != nullptr) {
            const uintptr_t f_c = vt[0x2c0 / 8];
            if (f_c == fn_cvis && fn_cvis != 0u) {
                if (node[0xf8] != 0u) mask |= 0x02u;
            } else if (f_c == fn_cret1 && fn_cret1 != 0u) {
                mask |= 0x02u;
            } else {
                mask |= 0x08u;
            }
        }
        vis_mask[i] = mask;
    }
}

void mac_collect_render_objects_core(
    uint8_t*                      gui_gfx,
    const float*                  parent_mat,
    uint8_t*                      first_node,
    const int32_t*                clip_rect,
    void*                         out_render,
    void*                         out_hover,
    void*                         out_extra,
    const MacGuiCollectCallbacks& cb,
    MacGuiCollectMetrics*         metrics,
    MacSiblingMirrorTable*        mirrors)
{
    if (!first_node || !gui_gfx || !parent_mat) return;
    MacGuiCollectCtx ctx{};
    mac_init_collect_ctx(ctx, gui_gfx, out_render, out_hover, out_extra, cb, metrics, mirrors);
    mac_collect_render_list(ctx, parent_mat[12], parent_mat[13], first_node, clip_rect);
}

void mac_cull_icons_core(
    uint8_t* const*              icons,
    int32_t                      count,
    MacCullIconsScratch&         scratch,
    const MacCullIconsCallbacks& cb,
    MacCullIconsMetrics*         metrics)
{
    if (!icons || count <= 0) return;

    for (int g = 0; g < 5; ++g) {
        scratch.buckets[g].clear();
    }

    uint64_t gal_skipped = 0;

    for (int32_t i = 0; i < count; ++i) {
        if (i + 4 < count) {
            __builtin_prefetch(icons[i + 4], 0, 3);
        }
        uint8_t* const icon = icons[i];
        icon[0x7cu] = 0u;

        auto* const vt = *reinterpret_cast<uintptr_t**>(icon);

        uint8_t should_cull = 0u;
        const uintptr_t f_sc = vt[0x68 / 8];
        if (f_sc == cb.fn_should_cull_fast && cb.fn_should_cull_fast != 0u) {
            should_cull = icon[0x10u];
        } else {
            using ShouldCullFn = uint8_t (*)(void*);
            should_cull = reinterpret_cast<ShouldCullFn>(f_sc)(icon);
        }
        if (should_cull == 0u) continue;

        const uintptr_t f_grp = vt[0x38 / 8];
        if (f_grp == cb.fn_gal_group_fast && cb.fn_gal_group_fast != 0u) {
            ++gal_skipped;
            continue;
        }
        using GetGroupFn = int32_t (*)(void*);
        const uint32_t grp = static_cast<uint32_t>(reinterpret_cast<GetGroupFn>(f_grp)(icon));
        if (grp >= 5u) {
            ++gal_skipped;
            continue;
        }

        // AAPCS64 HFA: 4-float rect returned in s0..s3
        using GetRectFn = MacVec4f (*)(void*);
        const MacVec4f rect = reinterpret_cast<GetRectFn>(vt[0x48 / 8])(icon);
        scratch.buckets[grp].push_back({ icon, rect.x, rect.y, rect.z, rect.w });
    }

    if (metrics) {
        metrics->icons_scanned     += static_cast<uint64_t>(count);
        metrics->gal_icons_skipped += gal_skipped;
    }

    for (int g = 0; g < 5; ++g) {
        const auto& items = scratch.buckets[g];
        const size_t n = items.size();
        if (n <= 1u) {
            if (n == 1u && metrics) {
                ++metrics->singletons_elided;
            }
            continue;
        }

        scratch.clusters.clear();
        scratch.boxes.clear();
        if (scratch.clusters.capacity() < n) {
            scratch.clusters.reserve(n);
            scratch.boxes.reserve(n);
        }

        for (size_t i = 0; i < n; ++i) {
            const auto& it = items[i];
            const float ix0 = it.x;
            const float iy0 = it.y;
            const float ix1 = it.x + it.w;
            const float iy1 = it.y + it.h;

            bool placed = false;
            const size_t nc = scratch.boxes.size();
            for (size_t k = 0; k < nc; ++k) {
                auto& b = scratch.boxes[k];
                if (b.count >= 32) continue;
                if (!(b.x0 > ix1 || ix0 > b.x1 || b.y0 > iy1 || iy0 > b.y1)) {
                    auto& c = scratch.clusters[k];
                    c.entries[c.count++] = it;
                    mac_recompute_cluster_bounds(c, b);
                    placed = true;
                    break;
                }
            }

            if (!placed) {
                scratch.clusters.emplace_back();
                auto& c = scratch.clusters.back();
                c.count      = 1;
                c.pad        = 0;
                c.entries[0] = it;
                c.bx         = ix0;
                c.by         = iy0;
                c.bw         = it.w;
                c.bh         = it.h;
                scratch.boxes.push_back({ ix0, iy0, ix1, iy1, 1 });
            }
        }

        const size_t nc = scratch.boxes.size();
        if (nc > 1u) {
            bool merged = true;
            while (merged) {
                merged = false;
                for (size_t i = nc - 1u; i > 0u; --i) {
                    auto& bi = scratch.boxes[i];
                    if (bi.count == 0) continue;
                    for (size_t j = 0; j < i; ++j) {
                        auto& bj = scratch.boxes[j];
                        if (bj.count + bi.count > 32) continue;
                        if (!(bj.x0 > bi.x1 || bi.x0 > bj.x1 || bj.y0 > bi.y1 || bi.y0 > bj.y1)) {
                            auto& ci = scratch.clusters[i];
                            auto& cj = scratch.clusters[j];
                            for (int32_t e = 0; e < ci.count && cj.count < 32; ++e) {
                                cj.entries[cj.count++] = ci.entries[e];
                            }
                            mac_recompute_cluster_bounds(cj, bj);
                            ci.count = 0;
                            bi.count = 0;
                            bi.x0 = bi.y0 = bi.x1 = bi.y1 = 0.0f;
                            merged = true;
                            break;
                        }
                    }
                }
            }
        }

        for (size_t k = 0; k < nc; ++k) {
            auto& c = scratch.clusters[k];
            if (c.count >= 2) {
                // Exact match to 0x01dc40fc insertion sort (<= 32 entries) on uint64_t vt[+0x40]
                using GetSortKeyFn = uint64_t (*)(void*);
                for (int32_t i = 1; i < c.count; ++i) {
                    const MacIconClusterEntry cur = c.entries[i];
                    auto* const cur_vt = *reinterpret_cast<uintptr_t**>(cur.icon);
                    const uint64_t cur_key = reinterpret_cast<GetSortKeyFn>(cur_vt[0x40 / 8])(cur.icon);
                    int32_t j = i;
                    while (j > 0) {
                        auto* const prev_vt = *reinterpret_cast<uintptr_t**>(c.entries[j - 1].icon);
                        const uint64_t prev_key =
                            reinterpret_cast<GetSortKeyFn>(prev_vt[0x40 / 8])(c.entries[j - 1].icon);
                        if (!(cur_key < prev_key)) {
                            break;
                        }
                        c.entries[j] = c.entries[j - 1];
                        --j;
                    }
                    c.entries[j] = cur;
                }

                float pos[2] = { c.bx + c.bw * 0.5f, c.by };
                for (int32_t i = 0; i < c.count; ++i) {
                    if (cb.apply_pos) {
                        cb.apply_pos(c.entries[i].icon, pos);
                    } else {
                        auto* const ic = static_cast<uint8_t*>(c.entries[i].icon);
                        *reinterpret_cast<float*>(ic + 0x74u) = pos[0];
                        *reinterpret_cast<float*>(ic + 0x78u) = pos[1];
                        ic[0x7cu] = 1u;
                    }
                    pos[1] += c.entries[i].h;
                }
                if (metrics) {
                    ++metrics->clusters_applied;
                }
            } else if (c.count == 1 && metrics) {
                ++metrics->singletons_elided;
            }
        }
    }
}

int32_t mac_compact_ptrs_by_vtable(void** data, int32_t count, uintptr_t drop_vtable) noexcept {
    if (!data || count <= 0) return 0;
    int32_t write = 0;
    for (int32_t i = 0; i < count; ++i) {
        void* const p = data[i];
        if (p != nullptr && *reinterpret_cast<const uintptr_t*>(p) == drop_vtable) {
            continue;
        }
        data[write++] = p;
    }
    return write;
}

int32_t mac_compact_ptrs_by_sorted_set(
    void**             data,
    int32_t            count,
    const void* const* sorted_drops,
    size_t             num_drops) noexcept
{
    if (!data || count <= 0) return 0;
    if (!sorted_drops || num_drops == 0u) return count;
    int32_t write = 0;
    if (num_drops == 1u) {
        const void* const target = sorted_drops[0];
        for (int32_t i = 0; i < count; ++i) {
            if (data[i] != target) {
                data[write++] = data[i];
            }
        }
        return write;
    }
    const void* const* const end = sorted_drops + num_drops;
    for (int32_t i = 0; i < count; ++i) {
        if (!std::binary_search(sorted_drops, end, static_cast<const void*>(data[i]))) {
            data[write++] = data[i];
        }
    }
    return write;
}

bool mac_is_pos_on_screen_grid(
    const uint8_t* grid_cells,
    int32_t        grid_size,
    float          gal_map_scale,
    const float*   pos3) noexcept
{
    if (!grid_cells || grid_size <= 0 || !pos3) return true;
    const float min_bound = gal_map_scale * -500.0f;
    const float max_bound = gal_map_scale *  500.0f;
    const float span      = max_bound - min_bound;
    if (!(span > 0.0f)) return true;

    const float gf = static_cast<float>(grid_size);
    int32_t gx = static_cast<int32_t>(((pos3[0] - min_bound) * gf) / span);
    int32_t gz = static_cast<int32_t>(((pos3[2] - min_bound) * gf) / span);
    if (gx < 0) gx = 0;
    if (gx >= grid_size) gx = grid_size - 1;
    if (gz < 0) gz = 0;
    if (gz >= grid_size) gz = grid_size - 1;
    return (grid_cells[gz * grid_size + gx] != 0u);
}

MacPaceDecision mac_eval_pace_state(const MacPaceInput& in, MacPaceState& st) noexcept {
    MacPaceDecision out{};

    if (!in.window_active) {
        st.was_minimized = true;
        out.is_minimized = true;
        return out;
    }

    if (st.was_minimized) {
        st.was_minimized          = false;
        st.input_grace_until_tick = in.now_ticks + st.grace_ticks;
        out.force_immediate       = true;
        return out;
    }

    if (!in.has_idler || in.exiting) {
        return out;
    }

    const bool sys_changed = (!st.cam_initialized) || (in.viewed_system_id != st.last_viewed_sys);
    const bool cam_changed =
        (!st.cam_initialized) ||
        mac_float_arr_changed(in.cam_vp,  st.last_vp,  16, 1e-3f) ||
        mac_float_arr_changed(in.cam_pos, st.last_pos,  3, 1e-2f);

    if (sys_changed || cam_changed) {
        st.cam_initialized = true;
        st.last_viewed_sys = in.viewed_system_id;
        std::memcpy(st.last_vp,  in.cam_vp,  sizeof(st.last_vp));
        std::memcpy(st.last_pos, in.cam_pos, sizeof(st.last_pos));
        st.input_grace_until_tick = in.now_ticks + st.grace_ticks;
        out.force_immediate       = true;
        return out;
    }

    if (in.user_input_active) {
        st.input_grace_until_tick = in.now_ticks + st.grace_ticks;
        out.force_immediate       = true;
        return out;
    }

    if (in.now_ticks < st.input_grace_until_tick) {
        return out;
    }

    if (in.viewed_system_id == -1 && in.game_paused == 0u && in.game_speed >= 3) {
        out.should_pace_ff = true;
    }
    return out;
}

bool mac_should_skip_outer_render(
    const MacPaceDecision& dec,
    int64_t                now_ticks,
    int64_t                last_rendered_tick,
    int32_t                fast_hz,
    int64_t                pace_interval_ticks,
    int64_t                min_drain_interval_ticks,
    int64_t                ff_drain_interval_ticks,
    bool*                  out_is_min_skip) noexcept
{
    if (out_is_min_skip) *out_is_min_skip = false;

    if (dec.is_minimized) {
        if (last_rendered_tick != 0 &&
            min_drain_interval_ticks > 0 &&
            (now_ticks - last_rendered_tick) < min_drain_interval_ticks) {
            if (out_is_min_skip) *out_is_min_skip = true;
            return true;
        }
        return false;
    }

    if (fast_hz >= 0 && dec.should_pace_ff) {
        const int64_t eff_interval =
            (fast_hz == 0) ? ff_drain_interval_ticks : pace_interval_ticks;
        if (last_rendered_tick != 0 &&
            eff_interval > 0 &&
            (now_ticks - last_rendered_tick) < eff_interval) {
            return true;
        }
    }

    return false;
}

void mac_resolve_smooth_config(int32_t* out_budget_ms, int32_t* out_hold_ms) noexcept {
    int32_t budget_ms = mac_env_int("MTS_RENDER_SMOOTH_TICK_MS", -1);
    if (budget_ms < 0) {
        budget_ms = mac_env_int("MTS_SMOOTH_INTERACT_TICK_MS", kDefaultSmoothBudgetMs);
    }
    if (budget_ms < 1)  budget_ms = 1;
    if (budget_ms > 16) budget_ms = 16;

    int32_t hold_ms = mac_env_int("MTS_RENDER_SMOOTH_MS", -1);
    if (hold_ms < 0) {
        hold_ms = mac_env_int("MTS_SMOOTH_INTERACT_MS", kDefaultSmoothHoldMs);
    }
    if (hold_ms < 0)    hold_ms = 0;
    if (hold_ms > 2000) hold_ms = 2000;

    if (out_budget_ms) *out_budget_ms = budget_ms;
    if (out_hold_ms)   *out_hold_ms   = hold_ms;
}

bool mac_eval_smooth_cam_trigger(
    int64_t      now_ticks,
    int64_t      sample_period_ticks,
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
    int64_t*     io_last_sample_tick,
    bool*        out_is_sys_switch,
    bool*        out_perceptible_cam_moved,
    bool*        out_lock_suppressed) noexcept
{
    if (out_is_sys_switch)         *out_is_sys_switch = false;
    if (out_perceptible_cam_moved) *out_perceptible_cam_moved = false;
    if (out_lock_suppressed)       *out_lock_suppressed = false;
    if (!cam_vp || !cam_pos || !io_initialized || !io_last_viewed_sys ||
        !io_last_vp || !io_last_pos || !io_last_sample_tick) {
        return false;
    }

    if (!*io_initialized) {
        *io_initialized     = true;
        *io_last_viewed_sys = viewed_system_id;
        std::memcpy(io_last_vp,  cam_vp,  16u * sizeof(float));
        std::memcpy(io_last_pos, cam_pos, 3u * sizeof(float));
        *io_last_sample_tick = now_ticks;
        return false;
    }

    if (viewed_system_id != *io_last_viewed_sys) {
        *io_last_viewed_sys = viewed_system_id;
        std::memcpy(io_last_vp,  cam_vp,  16u * sizeof(float));
        std::memcpy(io_last_pos, cam_pos, 3u * sizeof(float));
        *io_last_sample_tick = now_ticks;
        if (out_is_sys_switch) *out_is_sys_switch = true;
        return true;
    }

    constexpr float kSmoothVpRotEps   = 5e-3f;
    constexpr float kSmoothVpTransEps = 0.25f;
    constexpr float kSmoothPosEps     = 0.25f;

    const bool rot_diff   = mac_float_arr_changed(cam_vp,      io_last_vp,      12u, kSmoothVpRotEps);
    const bool trans_diff = mac_float_arr_changed(cam_vp + 12, io_last_vp + 12, 4u,  kSmoothVpTransEps);
    const bool pos_diff   = mac_float_arr_changed(cam_pos,     io_last_pos,     3u,  kSmoothPosEps);
    const bool moved      = rot_diff || trans_diff || pos_diff;

    if (moved) {
        std::memcpy(io_last_vp,  cam_vp,  16u * sizeof(float));
        std::memcpy(io_last_pos, cam_pos, 3u * sizeof(float));
        *io_last_sample_tick = now_ticks;
        if (out_perceptible_cam_moved) *out_perceptible_cam_moved = true;

        if (!focused_or_inside) {
            return false;
        }
        if (cam_locked && !cam_input_active && !rot_diff) {
            if (out_lock_suppressed) *out_lock_suppressed = true;
            return false;
        }
        return true;
    }

    if (sample_period_ticks <= 0 || now_ticks < *io_last_sample_tick ||
        (now_ticks - *io_last_sample_tick) >= sample_period_ticks) {
        std::memcpy(io_last_vp,  cam_vp,  16u * sizeof(float));
        std::memcpy(io_last_pos, cam_pos, 3u * sizeof(float));
        *io_last_sample_tick = now_ticks;
    }
    return false;
}

bool mac_smooth_budget_should_defer(
    int64_t   now_ticks,
    int64_t   smooth_until_tick,
    int64_t   frame_period_ticks,
    int64_t   sim_budget_ticks,
    bool      is_single_player,
    bool      window_active,
    uint8_t   game_paused,
    int32_t   game_speed,
    uint8_t   in_midtick,
    bool      upcoming_is_day_tick,
    bool*     io_window_active,
    int64_t*  io_window_start_tick,
    int64_t*  io_sim_used_ticks,
    uint32_t* io_ticks_in_window,
    uint32_t  rendered_since_tick,
    int64_t   est_subtick_ticks,
    int64_t   last_day_tick_ticks) noexcept
{
    if (!is_single_player || !window_active ||
        game_paused != 0u || game_speed < 3 || in_midtick != 0u) {
        if (io_window_active)   *io_window_active   = false;
        if (io_sim_used_ticks)  *io_sim_used_ticks  = 0;
        if (io_ticks_in_window) *io_ticks_in_window = 0u;
        return false;
    }
    if (now_ticks >= smooth_until_tick) {
        if (io_window_active)     *io_window_active     = false;
        if (io_window_start_tick) *io_window_start_tick = 0;
        if (io_sim_used_ticks)    *io_sim_used_ticks    = 0;
        if (io_ticks_in_window)   *io_ticks_in_window   = 0u;
        return false;
    }
    if (sim_budget_ticks <= 0 || frame_period_ticks <= 0 ||
        !io_window_active || !io_window_start_tick || !io_sim_used_ticks || !io_ticks_in_window) {
        return false;
    }

    if (!*io_window_active || now_ticks < *io_window_start_tick ||
        (now_ticks - *io_window_start_tick) >= frame_period_ticks) {
        *io_window_active     = true;
        *io_window_start_tick = now_ticks;
        *io_sim_used_ticks    = 0;
        *io_ticks_in_window   = 0u;
        return false; // Always allow >= 1 tick per frame window
    }

    if (*io_ticks_in_window == 0u) {
        return false;
    }
    if (rendered_since_tick == 0u) {
        return true;
    }
    if (*io_sim_used_ticks >= sim_budget_ticks) {
        return true;
    }
    if (upcoming_is_day_tick) {
        if (*io_sim_used_ticks > 0 && last_day_tick_ticks > 0 &&
            (*io_sim_used_ticks + last_day_tick_ticks) > sim_budget_ticks) {
            return true;
        }
    } else if (est_subtick_ticks > 0 && (*io_sim_used_ticks + est_subtick_ticks) > sim_budget_ticks) {
        return true;
    }
    return false;
}

void mac_smooth_budget_record_tick(
    int64_t   tick_start_tick,
    int64_t   tick_dur_ticks,
    bool      was_day_tick,
    bool*     io_window_active,
    int64_t*  io_window_start_tick,
    int64_t*  io_sim_used_ticks,
    uint32_t* io_ticks_in_window,
    int64_t*  io_est_subtick_ticks,
    int64_t*  io_last_day_tick_ticks) noexcept
{
    const int64_t dur = (tick_dur_ticks > 0) ? tick_dur_ticks : 0;
    if (io_window_active && io_window_start_tick && io_sim_used_ticks && io_ticks_in_window) {
        if (!*io_window_active) {
            *io_window_active     = true;
            *io_window_start_tick = tick_start_tick;
            *io_sim_used_ticks    = 0;
            *io_ticks_in_window   = 0u;
        }
        *io_sim_used_ticks += dur;
        ++(*io_ticks_in_window);
    }
    if (was_day_tick) {
        if (io_last_day_tick_ticks) *io_last_day_tick_ticks = dur;
    } else if (io_est_subtick_ticks) {
        if (*io_est_subtick_ticks <= 0) {
            *io_est_subtick_ticks = dur;
        } else if (dur < *io_est_subtick_ticks) {
            *io_est_subtick_ticks = (*io_est_subtick_ticks + dur * 3LL) / 4LL;
        } else {
            *io_est_subtick_ticks = (*io_est_subtick_ticks + dur) / 2LL;
        }
    }
}

// ============================================================================
// Module Lifecycle (init / shutdown)
// ============================================================================

MacModuleStatus init_opt_mac_render(const MacContext& ctx) {
    MacModuleStatus status{};
    status.name = "opt_mac_render";

    const bool master          = mac_env_bool("MTS_OPT_RENDER", mac_env_bool("MTS_OPT_S6_RENDER", false));
    const int32_t fast_hz      = mac_env_int("MTS_RENDER_FAST_HZ", -1);
    const bool en_gui          = mac_env_bool("MTS_OPT_RENDER_GUI",       master);
    const bool en_gui_tree     = mac_env_bool("MTS_OPT_RENDER_GUITREE",   en_gui);
    const bool en_cull_icons   = mac_env_bool("MTS_OPT_RENDER_CULLICONS", master);
    const bool en_map_icons    = mac_env_bool("MTS_OPT_RENDER_MAPICONS",  master);
    const bool en_gal_icons    = mac_env_bool("MTS_OPT_RENDER_GALICONS",  master);
    const bool en_input_fast   = mac_env_bool("MTS_OPT_RENDER_INPUT",     master);
    const bool en_render_pace  = mac_env_bool("MTS_OPT_RENDER_PACE",      master || fast_hz >= 0);
    const bool en_smooth       = mac_env_bool("MTS_RENDER_SMOOTH_INTERACT", master);
    const bool en_vbo_orphan   = mac_env_bool("MTS_OPT_RENDER_VBO_ORPHAN", master);
    const bool en_app_nap      = mac_env_bool("MTS_DISABLE_APP_NAP",      true);

    const bool any_active = en_gui || en_gui_tree || en_cull_icons || en_map_icons ||
                            en_gal_icons || en_input_fast || en_render_pace || en_smooth ||
                            en_vbo_orphan || en_app_nap;
    if (!any_active) {
        status.enabled = false;
        std::snprintf(status.detail, sizeof(status.detail), "disabled (MTS_OPT_RENDER=0, MTS_DISABLE_APP_NAP=0)");
        return status;
    }

    g_mr.exe_base             = ctx.exe_base;
    g_mr.log_fn               = ctx.log_fn;
    g_mr.enabled              = true;
    g_mr.pace_state           = MacPaceState{};
    g_mr.pregate_cache_ticks  = 0;
    g_mr.pregate_cached_allow = true;

    g_mr.enable_gui_collect     = en_gui;
    g_mr.enable_gui_tree        = en_gui_tree;
    g_mr.enable_cull_icons      = en_cull_icons;
    g_mr.enable_map_icon_mgr    = en_map_icons;
    g_mr.enable_gal_icons       = en_gal_icons;
    g_mr.enable_input_fast      = en_input_fast;
    g_mr.enable_render_pace     = en_render_pace;
    g_mr.enable_smooth_interact = en_smooth;
    g_mr.enable_vbo_orphan      = en_vbo_orphan;
    g_mr.enable_app_nap_disable = en_app_nap;

    g_mr.fast_hz  = (fast_hz > 240) ? 240 : fast_hz;
    g_mr.grace_ms = mac_env_int("MTS_RENDER_INPUT_GRACE_MS", 500);
    if (g_mr.grace_ms < 0)    g_mr.grace_ms = 0;
    if (g_mr.grace_ms > 2000) g_mr.grace_ms = 2000;
    mac_resolve_smooth_config(&g_mr.smooth_tick_ms, &g_mr.smooth_ms);

    const uint32_t p_cores = (ctx.topo.p_cores > 0u) ? ctx.topo.p_cores : 4u;
    const uint32_t default_thr = (p_cores >= 8u) ? 8u : ((p_cores >= 4u) ? 4u : 2u);
    int32_t cfg_thr = mac_env_int("MTS_OPT_RENDER_THREADS", static_cast<int>(default_thr));
    if (cfg_thr < 1)  cfg_thr = 1;
    if (cfg_thr > 12) cfg_thr = 12;
    g_mr.pool.configure(static_cast<uint32_t>(cfg_thr));

    g_mr.sibling_mirrors.prescan_dispatch         = &mac_live_prescan_dispatch;
    g_mr.sibling_mirrors.subtree_prescan_dispatch = &mac_live_subtree_prescan_dispatch;
    g_mr.sibling_mirrors.prescan_user_ctx         = nullptr;

    const uint64_t raw_hz = (ctx.topo.cntfrq_hz > 0u) ? ctx.topo.cntfrq_hz : mac_cntfrq_hz();
    g_mr.cntfrq_hz = (raw_hz > 0u) ? static_cast<int64_t>(raw_hz) : 24000000LL;
    g_mr.min_drain_interval_ticks       = g_mr.cntfrq_hz / 4LL;  // 250 ms (4 Hz)
    g_mr.ff_drain_interval_ticks        = g_mr.cntfrq_hz / 2LL;  // 500 ms (2 Hz)
    g_mr.poll_16ms_ticks                = (g_mr.cntfrq_hz * 16LL) / 1000LL;
    g_mr.pregate_ttl_ticks              = g_mr.cntfrq_hz / 1000LL; // ~1.0 ms
    g_mr.pace_state.grace_ticks         = (g_mr.cntfrq_hz * g_mr.grace_ms) / 1000LL;
    g_mr.smooth_window_ticks            = (g_mr.cntfrq_hz * g_mr.smooth_ms) / 1000LL;
    g_mr.smooth_sys_window_ticks        = (g_mr.cntfrq_hz * (g_mr.smooth_ms + 100)) / 1000LL;
    g_mr.smooth_tick_budget_ticks       = (g_mr.cntfrq_hz * g_mr.smooth_tick_ms) / 1000LL;
    g_mr.smooth_frame_period_ticks      = (g_mr.cntfrq_hz * 16000LL) / 1000000LL;
    g_mr.smooth_cam_sample_period_ticks = (g_mr.cntfrq_hz * 14000LL) / 1000000LL;
    g_mr.cam_input_grace_ticks          = (g_mr.cntfrq_hz * 250LL) / 1000LL;

    if (g_mr.fast_hz > 0) {
        g_mr.pace_interval_ticks = g_mr.cntfrq_hz / g_mr.fast_hz;
        g_mr.icon_interval_ticks = g_mr.pace_interval_ticks;
    } else {
        g_mr.pace_interval_ticks = 0;
        g_mr.icon_interval_ticks = 0;
    }

    if (g_mr.enable_app_nap_disable && g_mr.app_nap_token == nullptr) {
        g_mr.app_nap_token = mac_acquire_app_nap_token(
            "TrueMultiThreadingStellaris OpenGL-on-Metal Render & Simulation Pacing");
    }

    uint32_t ok   = 0;
    uint32_t fail = 0;

    if (ctx.exe_base != 0 && ctx.install_detour != nullptr) {
        // Bind engine helper addresses
        g_mr.fn_carray_insert_at = reinterpret_cast<CArrayInsertAtFn>(
            ctx.exe_base + render_rva::kFnCArrayInsertAt);
        g_mr.fn_task_pool_pair = reinterpret_cast<TaskPoolPairFn>(
            ctx.exe_base + render_rva::kFnTaskPoolPair);
        g_mr.fn_pfor_desc_init = reinterpret_cast<TaskPForDescInitFn>(
            ctx.exe_base + render_rva::kFnTaskPForDescInit);
        g_mr.fn_gal_icon_pfor = reinterpret_cast<GalIconParallelForFn>(
            ctx.exe_base + render_rva::kFnGalIconParallelFor);

        g_mr.gui_cb.fn_is_visible      = ctx.exe_base + render_rva::kFnIsVisibleByteB1;
        g_mr.gui_cb.fn_children_vis    = ctx.exe_base + render_rva::kFnChildrenVisByteF8;
        g_mr.gui_cb.fn_children_ret1   = ctx.exe_base + render_rva::kFnChildrenVisRet1;
        g_mr.gui_cb.fn_ret_true        = ctx.exe_base + render_rva::kFnShouldRenderRet1;
        g_mr.gui_cb.fn_ret_false       = ctx.exe_base + render_rva::kFnPreCollectRet0;
        g_mr.gui_cb.fn_should_render_f = ctx.exe_base + render_rva::kFnShouldRenderFlag14F;
        g_mr.gui_cb.visible_counter    = reinterpret_cast<uint32_t*>(
            ctx.exe_base + render_rva::kGlobalGuiVisCounter);
        g_mr.gui_cb.hit_const_a        = reinterpret_cast<const void*>(
            ctx.exe_base + render_rva::kGlobalGuiHitConstA);
        g_mr.gui_cb.hit_const_b        = reinterpret_cast<const void*>(
            ctx.exe_base + render_rva::kGlobalGuiHitConstB);
        g_mr.gui_cb.push_back_slow     = reinterpret_cast<void* (*)(void*, int32_t, void**)>(
            ctx.exe_base + render_rva::kFnCArrayPushBack);

        g_mr.cull_cb.fn_should_cull_fast = ctx.exe_base + render_rva::kFnMapIconShouldCull;
        g_mr.cull_cb.fn_gal_group_fast   = ctx.exe_base + render_rva::kFnGalObjGetCullGroup;
        g_mr.cull_cb.apply_pos           = reinterpret_cast<void (*)(void*, const float*)>(
            ctx.exe_base + render_rva::kFnApplyClusterPos);

        uintptr_t installed_addrs[32] = {};
        size_t    installed_cnt       = 0;
        auto record_hook = [&](uintptr_t rva) noexcept {
            if (installed_cnt < 32u) {
                installed_addrs[installed_cnt++] = ctx.exe_base + rva;
            }
        };

        // S6R1: CGuiGraphics::CollectRenderObjects + 5 C2dObject tree mutators
        if (g_mr.enable_gui_collect) {
            if (ctx.install_detour(
                    "S6R1_CollectRenderObjects",
                    ctx.exe_base + render_rva::kRvaCollectRenderObjects,
                    render_rva::kSigCollectRenderObjects,
                    reinterpret_cast<void*>(&detour_collect_render_objects),
                    reinterpret_cast<void**>(&g_mr.orig_collect_render))) {
                ++ok;
                record_hook(render_rva::kRvaCollectRenderObjects);
            } else {
                g_mr.enable_gui_collect = false;
                g_mr.enable_gui_tree    = false;
                ++fail;
            }
        }

        if (g_mr.enable_gui_tree) {
            uint32_t tree_ok = 0u;
            if (ctx.install_detour(
                    "S6R1t1_C2dObjDtor",
                    ctx.exe_base + render_rva::kRvaC2dObjDtor,
                    render_rva::kSigC2dObjDtor,
                    reinterpret_cast<void*>(&detour_c2d_dtor),
                    reinterpret_cast<void**>(&g_mr.orig_c2d_dtor))) { ++tree_ok; ++ok; record_hook(render_rva::kRvaC2dObjDtor); } else { ++fail; }

            if (ctx.install_detour(
                    "S6R1t2_C2dObjUnlink",
                    ctx.exe_base + render_rva::kRvaC2dObjUnlink,
                    render_rva::kSigC2dObjUnlink,
                    reinterpret_cast<void*>(&detour_c2d_unlink),
                    reinterpret_cast<void**>(&g_mr.orig_c2d_unlink))) { ++tree_ok; ++ok; record_hook(render_rva::kRvaC2dObjUnlink); } else { ++fail; }

            if (ctx.install_detour(
                    "S6R1t3_C2dObjAttachBack",
                    ctx.exe_base + render_rva::kRvaC2dObjAttachBack,
                    render_rva::kSigC2dObjAttachBack,
                    reinterpret_cast<void*>(&detour_c2d_attach_back),
                    reinterpret_cast<void**>(&g_mr.orig_c2d_attach_back))) { ++tree_ok; ++ok; record_hook(render_rva::kRvaC2dObjAttachBack); } else { ++fail; }

            if (ctx.install_detour(
                    "S6R1t4_C2dObjAttachFront",
                    ctx.exe_base + render_rva::kRvaC2dObjAttachFront,
                    render_rva::kSigC2dObjAttachFront,
                    reinterpret_cast<void*>(&detour_c2d_attach_front),
                    reinterpret_cast<void**>(&g_mr.orig_c2d_attach_frt))) { ++tree_ok; ++ok; record_hook(render_rva::kRvaC2dObjAttachFront); } else { ++fail; }

            if (ctx.install_detour(
                    "S6R1t5_C2dObjInsertAfter",
                    ctx.exe_base + render_rva::kRvaC2dObjInsertAfter,
                    render_rva::kSigC2dObjInsertAfter,
                    reinterpret_cast<void*>(&detour_c2d_insert_after),
                    reinterpret_cast<void**>(&g_mr.orig_c2d_ins_after))) { ++tree_ok; ++ok; record_hook(render_rva::kRvaC2dObjInsertAfter); } else { ++fail; }

            if (tree_ok != 5u) {
                g_mr.enable_gui_tree = false;
            }
        }

        // S6R2a: CMapIconManager::CullIcons
        if (g_mr.enable_cull_icons) {
            if (ctx.install_detour(
                    "S6R2a_MapIconCullIcons",
                    ctx.exe_base + render_rva::kRvaMapIconCullIcons,
                    render_rva::kSigMapIconCullIcons,
                    reinterpret_cast<void*>(&detour_cull_icons),
                    reinterpret_cast<void**>(&g_mr.orig_cull_icons))) {
                ++ok;
                record_hook(render_rva::kRvaMapIconCullIcons);
            } else {
                g_mr.enable_cull_icons = false;
                ++fail;
            }
        }

        // S6R2b: CMapIconManager::Update
        if (g_mr.enable_map_icon_mgr) {
            if (ctx.install_detour(
                    "S6R2b_MapIconMgrUpdate",
                    ctx.exe_base + render_rva::kRvaMapIconMgrUpdate,
                    render_rva::kSigMapIconMgrUpdate,
                    reinterpret_cast<void*>(&detour_map_icon_mgr_update),
                    reinterpret_cast<void**>(&g_mr.orig_map_icon_update))) {
                ++ok;
                record_hook(render_rva::kRvaMapIconMgrUpdate);
            } else {
                g_mr.enable_map_icon_mgr = false;
                ++fail;
            }
        }

        // S6R6: UpdateGalacticObjIcons + UpdateIconArray<CGalacticObjectMapIcon>
        if (g_mr.enable_gal_icons) {
            if (ctx.install_detour(
                    "S6R6a_UpdateGalObjIcons",
                    ctx.exe_base + render_rva::kRvaUpdateGalObjIcons,
                    render_rva::kSigUpdateGalObjIcons,
                    reinterpret_cast<void*>(&detour_update_gal_obj_icons),
                    reinterpret_cast<void**>(&g_mr.orig_update_gal_ic))) {
                ++ok;
                record_hook(render_rva::kRvaUpdateGalObjIcons);
            } else {
                ++fail;
            }

            if (ctx.install_detour(
                    "S6R6b_UpdateGalIconArray",
                    ctx.exe_base + render_rva::kRvaUpdateGalIconArray,
                    render_rva::kSigUpdateGalIconArray,
                    reinterpret_cast<void*>(&detour_update_gal_icon_array),
                    reinterpret_cast<void**>(&g_mr.orig_update_gal_arr))) {
                ++ok;
                record_hook(render_rva::kRvaUpdateGalIconArray);
            } else {
                ++fail;
            }
        }

        // S6R3a: CGui::HandleInput
        if (g_mr.enable_input_fast) {
            if (ctx.install_detour(
                    "S6R3a_GuiHandleInput",
                    ctx.exe_base + render_rva::kRvaGuiHandleInput,
                    render_rva::kSigGuiHandleInput,
                    reinterpret_cast<void*>(&detour_gui_handle_input),
                    reinterpret_cast<void**>(&g_mr.orig_gui_handle_in))) {
                ++ok;
                record_hook(render_rva::kRvaGuiHandleInput);
            } else {
                g_mr.enable_input_fast = false;
                ++fail;
            }
        }

        // S6R5a + S6R5b: OpenGL-on-Metal fast-forward pacing + minimized 4 Hz drain floor
        if (g_mr.enable_render_pace) {
            if (ctx.install_detour(
                    "S6R5a_AppUpdateOneFrame",
                    ctx.exe_base + render_rva::kRvaAppUpdateOneFrame,
                    render_rva::kSigAppUpdateOneFrame,
                    reinterpret_cast<void*>(&detour_app_update_one_frame),
                    reinterpret_cast<void**>(&g_mr.orig_update_frame))) {
                ++ok;
                record_hook(render_rva::kRvaAppUpdateOneFrame);
            } else {
                ++fail;
            }

            if (ctx.install_detour(
                    "S6R5b_InGameIdlerRender",
                    ctx.exe_base + render_rva::kRvaInGameIdlerRender,
                    render_rva::kSigInGameIdlerRender,
                    reinterpret_cast<void*>(&detour_ingame_idler_render),
                    reinterpret_cast<void**>(&g_mr.orig_ingame_render))) {
                ++ok;
                record_hook(render_rva::kRvaInGameIdlerRender);
            } else {
                ++fail;
            }

#if MTS_MAC_HAS_SCHEDULER_HDR
            if (fail == 0u) {
                mac_set_midtick_pregate(&mac_should_allow_midtick_render);
            }
#endif
        }

        // S6R7: Smooth interactive zoom/pan/system-entry frame budget
        if (g_mr.enable_smooth_interact) {
            if (ctx.install_detour(
                    "S6R7_UpdateTickSpeed",
                    ctx.exe_base + render_rva::kRvaUpdateTickSpeed,
                    render_rva::kSigUpdateTickSpeed,
                    reinterpret_cast<void*>(&detour_update_tick_speed),
                    reinterpret_cast<void**>(&g_mr.orig_update_tick_spd))) {
                ++ok;
                record_hook(render_rva::kRvaUpdateTickSpeed);
            } else {
                g_mr.enable_smooth_interact = false;
                ++fail;
            }
        }

        // S6R8: OpenGL-on-Metal dynamic VBO stream orphaning (eliminates GLDContextRec::flushResource stalls)
        if (g_mr.enable_vbo_orphan) {
            if (ctx.install_detour(
                    "S6R8_GfxOpenGLUpdateVB",
                    ctx.exe_base + render_rva::kRvaGfxOpenGLUpdateVB,
                    render_rva::kSigGfxOpenGLUpdateVB,
                    reinterpret_cast<void*>(&detour_gfx_opengl_update_vb),
                    reinterpret_cast<void**>(&g_mr.orig_gfx_update_vb))) {
                ++ok;
                record_hook(render_rva::kRvaGfxOpenGLUpdateVB);
            } else {
                g_mr.enable_vbo_orphan = false;
                ++fail;
            }
        }

        if (fail > 0u) {
#if MTS_MAC_HAS_SCHEDULER_HDR
            mac_set_midtick_pregate(nullptr);
#endif
            for (size_t i = installed_cnt; i > 0u; --i) {
                if (ctx.uninstall_hook) {
                    ctx.uninstall_hook(installed_addrs[i - 1u]);
                }
            }
            g_mr.orig_collect_render  = nullptr;
            g_mr.orig_c2d_dtor        = nullptr;
            g_mr.orig_c2d_unlink      = nullptr;
            g_mr.orig_c2d_attach_back = nullptr;
            g_mr.orig_c2d_attach_frt  = nullptr;
            g_mr.orig_c2d_ins_after   = nullptr;
            g_mr.orig_cull_icons      = nullptr;
            g_mr.orig_map_icon_update = nullptr;
            g_mr.orig_update_gal_ic   = nullptr;
            g_mr.orig_update_gal_arr  = nullptr;
            g_mr.orig_gui_handle_in   = nullptr;
            g_mr.orig_update_frame    = nullptr;
            g_mr.orig_ingame_render   = nullptr;
            g_mr.orig_update_tick_spd = nullptr;
            g_mr.orig_gfx_update_vb   = nullptr;
            g_mr.enable_gui_collect     = false;
            g_mr.enable_gui_tree        = false;
            g_mr.enable_cull_icons      = false;
            g_mr.enable_map_icon_mgr    = false;
            g_mr.enable_gal_icons       = false;
            g_mr.enable_input_fast      = false;
            g_mr.enable_render_pace     = false;
            g_mr.enable_smooth_interact = false;
            g_mr.enable_vbo_orphan      = false;
            ok                          = 0u;
        }
    }

    g_mr.hooks_ok     = ok;
    g_mr.hooks_failed = fail;

    status.enabled      = true;
    status.installed    = (fail == 0u) && ((ok > 0u) || (g_mr.app_nap_token != nullptr));
    status.hooks_ok     = ok;
    status.hooks_failed = fail;
    std::snprintf(
        status.detail,
        sizeof(status.detail),
        "gui=%d(tree=%d) cull=%d icons=%d gal=%d input=%d pace=%d smooth=%d(%dms/%dms) vbo_orphan=%d app_nap=%d thr=%u fast_hz=%d grace=%dms",
        g_mr.enable_gui_collect ? 1 : 0,
        g_mr.enable_gui_tree ? 1 : 0,
        g_mr.enable_cull_icons ? 1 : 0,
        g_mr.enable_map_icon_mgr ? 1 : 0,
        g_mr.enable_gal_icons ? 1 : 0,
        g_mr.enable_input_fast ? 1 : 0,
        g_mr.enable_render_pace ? 1 : 0,
        g_mr.enable_smooth_interact ? 1 : 0,
        g_mr.smooth_tick_ms,
        g_mr.smooth_ms,
        g_mr.enable_vbo_orphan ? 1 : 0,
        g_mr.app_nap_token ? 1 : 0,
        g_mr.pool.total_threads(),
        g_mr.fast_hz,
        g_mr.grace_ms);
    return status;
}

void shutdown_opt_mac_render() {
    if (!g_mr.enabled) return;
    if (g_mr.log_fn != nullptr) {
        char buf[448];
        std::snprintf(
            buf,
            sizeof(buf),
            "[opt_mac_render] shutdown: viewed_sys=%d(ever=%d sys_frames=%llu) outer_frames=%llu midtick_frames=%llu(pregate_skip=%llu) "
            "gal_calls=%llu(sysview_skip=%llu sys_prunes=%llu) cull=%llu gui=%llu(visited=%llu skipped=%llu) "
            "vbo_orphan=%llu(bytes=%llu fb=%llu) smooth_bursts=%llu(deferred=%llu)",
            g_mr.pace_state.last_viewed_sys,
            g_mr.ever_viewed_sys,
            static_cast<unsigned long long>(g_mr.sys_view_frames),
            static_cast<unsigned long long>(g_mr.outer_renders_seen),
            static_cast<unsigned long long>(g_mr.midtick_frames_seen),
            static_cast<unsigned long long>(g_mr.midtick_pregate_skips),
            static_cast<unsigned long long>(g_mr.gal_icons_calls),
            static_cast<unsigned long long>(g_mr.gal_icons_sysview_skip),
            static_cast<unsigned long long>(g_mr.gal_arr_sys_bulk_prunes),
            static_cast<unsigned long long>(g_mr.cull_icons_calls),
            static_cast<unsigned long long>(g_mr.gui_collect_calls),
            static_cast<unsigned long long>(g_mr.gui_nodes_visited),
            static_cast<unsigned long long>(g_mr.gui_nodes_skipped),
            static_cast<unsigned long long>(g_mr.vbo_orphan_uploads),
            static_cast<unsigned long long>(g_mr.vbo_orphan_bytes),
            static_cast<unsigned long long>(g_mr.vbo_fallback_uploads),
            static_cast<unsigned long long>(g_mr.smooth_bursts_triggered),
            static_cast<unsigned long long>(g_mr.smooth_ticks_deferred));
        g_mr.log_fn(buf);
    }
#if MTS_MAC_HAS_SCHEDULER_HDR
    mac_set_midtick_pregate(nullptr);
#endif
    g_mr.pool.shutdown();
    if (g_mr.app_nap_token != nullptr) {
        mac_release_app_nap_token(g_mr.app_nap_token);
        g_mr.app_nap_token = nullptr;
    }
    g_mr.hooks_ok            = 0;
    g_mr.hooks_failed        = 0;
    g_mr.pregate_cache_ticks = 0;
    g_mr.enabled             = false;
}

} // namespace mts::mac
