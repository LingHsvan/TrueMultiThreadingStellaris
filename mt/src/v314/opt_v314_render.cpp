#include "opt_v314_render.h"
#include "../hook.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <intrin.h>
#include <new>
#include <xmmintrin.h>

namespace mts::v314 {

// Pure testable S6R7 helpers (forward-declared here and in test_v314_render.cpp; no .h edit required)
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
using GuiObjUnlinkFn         = uint8_t(__fastcall*)(void* self);
using GuiObjAttachFn         = void(__fastcall*)(void* self, void* target);
using MapIconCullIconsFn     = void(__fastcall*)(void* mgr);
using MapIconMgrUpdateFn     = void(__fastcall*)(void* mgr, float dt);
using GuiHandleInputFn       = void(__fastcall*)(void* gui, void* mouse, void* arg3, void* events);
using AppUpdateOneFrameFn    = void(__fastcall*)(void* app, uint8_t b_outer_loop);
using InGameIdlerRenderFn    = void(__fastcall*)(void* idler);
using UpdateGalObjIconsFn    = void(__fastcall*)(void* mgr);
using UpdateGalIconArrayFn   = void(__fastcall*)(void* gal_icons, void* pool, void* all_icons);
using UpdateTickSpeedFn      = uint8_t(__fastcall*)(void* idler, float dt);
using CArrayPushBackFn       = void*(__fastcall*)(void* arr, void** elem);
using CArrayInsertAtFn       = void(__fastcall*)(void* arr, int32_t idx, void** elem);
using IsPosOnScreenGridFn    = uint8_t(__fastcall*)(void* mgr, const float* pos3);
using GalIconParallelForFn   = void*(__fastcall*)(void** out_ctx, const int32_t* range3, void** pp_array);
using WaitGroupWaitFn        = void(__fastcall*)(void* wg);
using WaitGroupVecDtorFn     = void(__fastcall*)(void* wg_vec);
using CrtFreeSizedFn         = void(__fastcall*)(void* ptr, size_t sz);
using GetDoubleClickTimeFn   = UINT(WINAPI*)();

// ============================================================================
// Hook / Patch Verification Table (consumed by get_render_verify_table & tests)
// ============================================================================

static constexpr RenderHookVerifyEntry kRenderVerifyTable[] = {
    { "S6R1_CollectRenderObjects", render_rva::kCollectRenderObjects, render_rva::kSigCollectRenderObjects, sizeof(render_rva::kSigCollectRenderObjects), false },
    { "S6R1t1_GuiObjDtor",         render_rva::kGuiObjDtor,           render_rva::kSigGuiObjDtor,           sizeof(render_rva::kSigGuiObjDtor),           false },
    { "S6R1t2_GuiObjUnlink",       render_rva::kGuiObjUnlink,         render_rva::kSigGuiObjUnlink,         sizeof(render_rva::kSigGuiObjUnlink),         false },
    { "S6R1t3_GuiObjAttachBack",   render_rva::kGuiObjAttachBack,     render_rva::kSigGuiObjAttachBack,     sizeof(render_rva::kSigGuiObjAttachBack),     false },
    { "S6R1t4_GuiObjAttachFront",  render_rva::kGuiObjAttachFront,    render_rva::kSigGuiObjAttachFront,    sizeof(render_rva::kSigGuiObjAttachFront),    false },
    { "S6R1t5_GuiObjInsertAfter",  render_rva::kGuiObjInsertAfter,    render_rva::kSigGuiObjInsertAfter,    sizeof(render_rva::kSigGuiObjInsertAfter),    false },
    { "S6R2a_MapIconCullIcons",    render_rva::kMapIconCullIcons,     render_rva::kSigMapIconCullIcons,     sizeof(render_rva::kSigMapIconCullIcons),     false },
    { "S6R2b_MapIconMgrUpdate",    render_rva::kMapIconMgrUpdate,     render_rva::kSigMapIconMgrUpdate,     sizeof(render_rva::kSigMapIconMgrUpdate),     false },
    { "S6R3a_GuiHandleInput",      render_rva::kGuiHandleInput,       render_rva::kSigGuiHandleInput,       sizeof(render_rva::kSigGuiHandleInput),       false },
    { "S6R3b_GuiHandleInputLoop",  render_rva::kGuiHandleInputLoop,   render_rva::kSigGuiHandleInputLoop,   sizeof(render_rva::kSigGuiHandleInputLoop),   true  },
    { "S6R5a_AppUpdateOneFrame",   render_rva::kAppUpdateOneFrame,    render_rva::kSigAppUpdateOneFrame,    sizeof(render_rva::kSigAppUpdateOneFrame),    false },
    { "S6R5b_InGameIdlerRender",   render_rva::kInGameIdlerRender,    render_rva::kSigInGameIdlerRender,    sizeof(render_rva::kSigInGameIdlerRender),    false },
    { "S6R6a_UpdateGalObjIcons",   render_rva::kUpdateGalObjIcons,    render_rva::kSigUpdateGalObjIcons,    sizeof(render_rva::kSigUpdateGalObjIcons),    false },
    { "S6R6b_UpdateGalIconArray",  render_rva::kUpdateGalIconArray,   render_rva::kSigUpdateGalIconArray,   sizeof(render_rva::kSigUpdateGalIconArray),   false },
    { "S6R7_UpdateTickSpeed",      render_rva::kUpdateTickSpeed,      render_rva::kSigUpdateTickSpeed,      sizeof(render_rva::kSigUpdateTickSpeed),      false },
};

// ============================================================================
// Persistent CCD0-Pinned Worker Pool (Race-Free Generation Barrier, 0 Heap Alloc)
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

        fn(ctx, 0u, n);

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

    SRWLOCK               lock_           = SRWLOCK_INIT;
    CONDITION_VARIABLE    cv_             = CONDITION_VARIABLE_INIT;
    std::vector<HANDLE>   workers_;
    uint32_t              total_threads_  = 8u;
    uint32_t              active_total_   = 1u;
    uint64_t              affinity_mask_  = 0u;
    bool                  is_amd_         = false;
    std::atomic<bool>     started_{ false };
    std::atomic<bool>     stopping_{ false };
    std::atomic<uint64_t> gen_{ 0u };
    std::atomic<uint32_t> remaining_{ 0u };
    std::atomic<uint32_t> sleeping_count_{ 0u };
    TaskFn                job_fn_          = nullptr;
    void*                 job_ctx_         = nullptr;
    uint32_t              job_num_workers_ = 1u;
};

static constexpr size_t   kMaxFilterWorkers         = 12u;
static constexpr uint32_t kV314IdlerCamLockTypeOff  = 0x470u; // CCamera+0x288 @ +0x1e8+0x288 (10 = unlocked)
static constexpr uint32_t kV314IdlerCamLockIdOff    = 0x474u; // CCamera+0x28c @ +0x1e8+0x28c (-1 = unlocked)
static constexpr uint32_t kV314GameStateSubTickOff  = 0x08u;  // sub-tick counter (inc, %10==0 -> DailyUpdate)
static constexpr int32_t  kS6DefaultSmoothHoldMs    = 150;    // tightened post-interaction hold (was 400ms)
static constexpr int32_t  kS6DefaultSmoothBudgetMs  = 10;     // cumulative sim budget per 16ms frame (was 16ms/tick)

struct S6RenderRuntime {
    uintptr_t exe_base   = 0;
    HMODULE   exe_module = nullptr;
    MtLogFn   log_fn     = nullptr;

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

    int32_t fast_hz             = -1;                       // -1 = unthrottled visible; 0 = skip idle FF (2Hz drain); 1..240 = Hz
    int32_t grace_ms            = 500;
    int32_t smooth_ms           = kS6DefaultSmoothHoldMs;   // post-interaction hold window (default 150ms)
    int32_t smooth_tick_ms      = kS6DefaultSmoothBudgetMs; // cumulative sim budget per 16ms frame (default 10ms)

    int64_t qpc_freq                     = 10000000;
    int64_t pace_interval_qpc            = 0;
    int64_t icon_interval_qpc            = 0;
    int64_t min_drain_interval_qpc       = 2500000; // 250 ms (4 Hz) minimized D3D11/Gfx drain floor
    int64_t ff_drain_interval_qpc        = 5000000; // 500 ms (2 Hz) fast_hz==0 D3D11/Gfx drain floor
    int64_t smooth_window_qpc            = 0;
    int64_t smooth_sys_window_qpc        = 0;
    int64_t smooth_tick_interval         = 0;
    int64_t smooth_tick_budget_qpc       = 0;
    int64_t smooth_frame_period_qpc      = 0;
    int64_t smooth_cam_sample_period_qpc = 0;
    int64_t cam_input_grace_qpc          = 0;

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
    WaitGroupWaitFn        fn_wg_wait           = nullptr;
    WaitGroupVecDtorFn     fn_wg_vec_dtor       = nullptr;
    CrtFreeSizedFn         fn_crt_free_sz       = nullptr;
    S6GuiCollectCallbacks  gui_cb{};
    S6CullIconsCallbacks   cull_cb{};

    // IAT hook state (S6R4)
    GetDoubleClickTimeFn   orig_get_dblclick    = nullptr;
    bool                   iat_dblclick_patched = false;
    S6DoubleClickCache     dblclick_cache{};

    // Mid-function stub state (S6R3b)
    void*                  gui_loop_stub        = nullptr;
    bool                   gui_loop_patched     = false;

    // Persistent worker pool & per-worker scratch
    S6RenderWorkerPool     pool;
    std::vector<int32_t>   filter_buckets[kMaxFilterWorkers];

    // S6R1v4 Per-Parent Direct-Sibling & Subtree Mirror table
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
    uint64_t               pregate_ttl_tsc        = 3400000ULL;
    bool                   pregate_cached_allow   = true;

    // S6R7 smooth-interact state (cumulative per-frame budget + lock-on/lerp-tail filtering)
    int64_t                smooth_until_qpc             = 0;
    int64_t                last_tick_qpc                = 0;
    uint32_t               rendered_since_tick          = 1u;
    int64_t                cam_input_until_qpc          = 0;
    POINT                  last_evt_cursor_pos          = { -99999, -99999 };
    bool                   evt_cursor_initialized       = false;
    uint64_t               last_cam_key_poll_ms         = 0;
    bool                   cached_cam_key_active        = false;
    bool                   smooth_cam_initialized       = false;
    int32_t                smooth_last_viewed_sys       = -2;
    float                  smooth_last_vp[16]           = {};
    float                  smooth_last_pos[3]           = {};
    int64_t                smooth_last_sample_qpc       = 0;
    bool                   smooth_budget_win_active     = false;
    int64_t                smooth_budget_win_start_qpc  = 0;
    int64_t                smooth_sim_used_qpc          = 0;
    uint32_t               smooth_ticks_in_window       = 0u;
    int64_t                smooth_est_subtick_qpc       = 0;
    int64_t                smooth_last_day_tick_qpc     = 0;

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
    uint64_t smooth_lock_suppressed  = 0;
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

static inline bool s6_float_arr_changed(const float* a, const float* b, size_t n, float eps) noexcept {
    for (size_t i = 0; i < n; ++i) {
        if (std::fabs(a[i] - b[i]) > eps) {
            return true;
        }
    }
    return false;
}

// ============================================================================
// S6R1v4 Per-Parent Adaptive Mirror Helpers
// ============================================================================

static inline void s6_recount_active_mirrors(S6SiblingMirrorTable& tbl) noexcept {
    uint32_t cnt = 0u;
    uint32_t sub_cnt = 0u;
    for (size_t k = 0; k < kS6MaxSiblingMirrors; ++k) {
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

static inline size_t s6_promote_mirror_slot(
    S6SiblingMirrorTable& tbl,
    uint8_t*              parent,
    uint32_t              sib_count) noexcept
{
    size_t target = kS6MaxSiblingMirrors;
    for (size_t k = 0; k < kS6MaxSiblingMirrors; ++k) {
        if (tbl.parents[k] == nullptr) {
            target = k;
            break;
        }
    }
    if (target == kS6MaxSiblingMirrors) {
        uint32_t min_cnt = sib_count;
        for (size_t k = 0; k < kS6MaxSiblingMirrors; ++k) {
            if (tbl.slots[k].last_count < min_cnt) {
                min_cnt = tbl.slots[k].last_count;
                target  = k;
            }
        }
    }
    if (target == kS6MaxSiblingMirrors) {
        return kS6MaxSiblingMirrors;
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
    s6_recount_active_mirrors(tbl);
    return target;
}

static inline void s6_recompute_cluster_bounds(S6IconCluster& c, S6HotClusterBox& b) {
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

static inline void s6_carray_push_fast(
    void* arr_ptr,
    void* elem,
    void (__fastcall* push_back_slow)(void*, void**))
{
    auto* const arr = static_cast<uint8_t*>(arr_ptr);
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
        push_back_slow(arr_ptr, &tmp);
    }
}

struct S6GuiCollectCtx {
    uint8_t*                     gui_gfx;
    void*                        out_render;
    void*                        out_hover;
    void*                        out_extra;
    const S6GuiCollectCallbacks* cb;
    S6GuiCollectMetrics*         metrics;
    S6SiblingMirrorTable*        mirrors;
    int32_t                      mouse_sx;
    int32_t                      mouse_sy;
    uint64_t                     mouse_pos_packed;
};

static inline void s6_init_collect_ctx(
    S6GuiCollectCtx&             ctx,
    uint8_t*                     gui_gfx,
    void*                        out_render,
    void*                        out_hover,
    void*                        out_extra,
    const S6GuiCollectCallbacks& cb,
    S6GuiCollectMetrics*         metrics,
    S6SiblingMirrorTable*        mirrors)
{
    ctx.gui_gfx          = gui_gfx;
    ctx.out_render       = out_render;
    ctx.out_hover        = out_hover;
    ctx.out_extra        = out_extra;
    ctx.cb               = &cb;
    ctx.metrics          = metrics;
    ctx.mirrors          = mirrors;
    ctx.mouse_sx         = 0;
    ctx.mouse_sy         = 0;
    ctx.mouse_pos_packed = *reinterpret_cast<const uint64_t*>(gui_gfx + render_rva::kGuiGfxMouseXOff);

    if (out_hover != nullptr) {
        const int32_t mx_i = static_cast<int32_t>(
            *reinterpret_cast<const float*>(gui_gfx + render_rva::kGuiGfxMouseXOff));
        const float   mx_f =
            (static_cast<float>(mx_i) * (*reinterpret_cast<const float*>(gui_gfx + render_rva::kGuiGfxScaleXOff)) /
             static_cast<float>(*reinterpret_cast<const int32_t*>(gui_gfx + render_rva::kGuiGfxWidthOff))) *
                static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(gui_gfx + render_rva::kGuiGfxVpXOff))) +
            static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(gui_gfx + render_rva::kGuiGfxOffXOff)));
        ctx.mouse_sx = static_cast<int32_t>(mx_f);

        const int32_t my_i = static_cast<int32_t>(
            *reinterpret_cast<const float*>(gui_gfx + render_rva::kGuiGfxMouseYOff));
        const float   my_f =
            (static_cast<float>(my_i) * (*reinterpret_cast<const float*>(gui_gfx + render_rva::kGuiGfxScaleYOff)) /
             static_cast<float>(*reinterpret_cast<const int32_t*>(gui_gfx + render_rva::kGuiGfxHeightOff))) *
                static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(gui_gfx + render_rva::kGuiGfxVpYOff))) +
            static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const int32_t*>(gui_gfx + render_rva::kGuiGfxOffYOff)));
        ctx.mouse_sy = static_cast<int32_t>(my_f);
    }
}

static inline int32_t s6_gui_clip_mode(const uint8_t* node) noexcept {
    return *reinterpret_cast<const int32_t*>(node + render_rva::kGuiObjClipModeOff);
}

static inline void s6_emit_visible_gui_node(
    const S6GuiCollectCtx& ctx,
    uint8_t*               node,
    const uintptr_t*       vt,
    const int32_t*         clip_rect,
    bool                   first_breaks_clip)
{
    const auto& cb = *ctx.cb;
    if (cb.visible_counter != nullptr) {
        ++(*cb.visible_counter);
    }

    if (clip_rect != nullptr && !first_breaks_clip) {
        int32_t r[4];
        if (s6_gui_clip_mode(node) == 1) {
            const auto* nr = reinterpret_cast<const int32_t*>(node + render_rva::kGuiObjScissorOff);
            r[0] = (nr[0] < clip_rect[0]) ? clip_rect[0] : nr[0];
            r[1] = (nr[1] < clip_rect[1]) ? clip_rect[1] : nr[1];
            r[2] = (nr[2] < clip_rect[2]) ? nr[2] : clip_rect[2];
            r[3] = (nr[3] < clip_rect[3]) ? nr[3] : clip_rect[3];
        } else {
            r[0] = clip_rect[0];
            r[1] = clip_rect[1];
            r[2] = clip_rect[2];
            r[3] = clip_rect[3];
        }
        node[render_rva::kGuiObjHasScissorOff] = 1u;
        std::memcpy(node + render_rva::kGuiObjScissorOff, r, 16);
    }

    // ShouldRender: vfn[+0x60]
    bool should_render = false;
    const uintptr_t f_sr = vt[0x60 / 8];
    if (f_sr == cb.fn_ret_true && cb.fn_ret_true != 0u) {
        should_render = true;
    } else if (f_sr == cb.fn_ret_false && cb.fn_ret_false != 0u) {
        should_render = false;
    } else if (f_sr == cb.fn_should_render_p && cb.fn_should_render_p != 0u) {
        should_render = (*reinterpret_cast<const uint64_t*>(node + render_rva::kGuiObjRenderPtrOff) != 0u);
    } else {
        using BoolFn = uint8_t(__fastcall*)(void*);
        should_render = (reinterpret_cast<BoolFn>(f_sr)(node) != 0u);
    }

    if (should_render) {
        const uintptr_t f_v48 = vt[0x48 / 8];
        if (f_v48 != cb.fn_ret_zero32 || cb.fn_ret_zero32 == 0u) {
            using PreFn = uint32_t(__fastcall*)(void*);
            (void)reinterpret_cast<PreFn>(f_v48)(node);
        }
        s6_carray_push_fast(ctx.out_render, node, cb.push_back_slow);
        if (ctx.metrics) {
            ++ctx.metrics->nodes_emitted;
        }
    }

    if (ctx.out_extra != nullptr &&
        *reinterpret_cast<const uint64_t*>(node + render_rva::kGuiObjHoverTagOff) != 0u) {
        s6_carray_push_fast(ctx.out_extra, node, cb.push_back_slow);
    }

    if (ctx.out_hover != nullptr &&
        *reinterpret_cast<const uint64_t*>(node + render_rva::kGuiObjHoverTagOff) != 0u) {
        uint8_t clipped_out = 0u;
        if (node[render_rva::kGuiObjHasScissorOff] != 0u) {
            const auto* nr = reinterpret_cast<const int32_t*>(node + render_rva::kGuiObjScissorOff);
            if (ctx.mouse_sx < nr[0] || ctx.mouse_sx >= nr[2] ||
                ctx.mouse_sy < nr[1] || ctx.mouse_sy >  nr[3]) {
                clipped_out = 1u;
            }
        }
        if (node[render_rva::kGuiObjAlwaysHoverOff] != 0u) {
            s6_carray_push_fast(ctx.out_hover, node, cb.push_back_slow);
        } else if (clipped_out == 0u) {
            uint32_t local_vec3[3] = { 0u, 0u, 0u };
            if (cb.hit_const_b != nullptr) {
                std::memcpy(local_vec3, cb.hit_const_b, 12);
            }
            using HitTestFn = float(__fastcall*)(
                void*, uint64_t, const void*, void*, const void*, uint8_t);
            const auto fn_hit = reinterpret_cast<HitTestFn>(vt[0x90 / 8]);
            const float res = fn_hit(
                node,
                ctx.mouse_pos_packed,
                cb.hit_const_a,
                local_vec3,
                cb.hit_const_b,
                clipped_out);
            if (!(res == 0.0f)) {
                s6_carray_push_fast(ctx.out_hover, node, cb.push_back_slow);
            }
        }
    }
}

static void s6_collect_render_list(
    const S6GuiCollectCtx& ctx,
    float                  parent_tx,
    float                  parent_ty,
    uint8_t*               first_node,
    const int32_t*         clip_rect);

static inline void s6_recurse_gui_children(
    const S6GuiCollectCtx& ctx,
    uint8_t*               node,
    float                  tx,
    float                  ty,
    const int32_t*         clip_rect)
{
    int32_t child_clip_buf[4];
    const int32_t* child_clip = nullptr;
    const int32_t clip_mode = s6_gui_clip_mode(node);
    if (clip_mode == 2) {
        child_clip = nullptr;
    } else if (clip_mode == 1) {
        std::memcpy(child_clip_buf, node + render_rva::kGuiObjScissorOff, 16);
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

    uint8_t* const child_head = *reinterpret_cast<uint8_t**>(node + render_rva::kGuiObjFirstChildOff);
    if (child_head != nullptr) {
        s6_collect_render_list(ctx, tx, ty, child_head, child_clip);
    }
}

static void s6_collect_render_list_tail(
    const S6GuiCollectCtx& ctx,
    float                  parent_tx,
    float                  parent_ty,
    uint8_t*               start_node,
    bool                   first_breaks_clip,
    const int32_t*         clip_rect,
    std::vector<uint8_t*>* capture_out,
    uint32_t*              out_count)
{
    const auto& cb = *ctx.cb;
    uint32_t count = 0u;
    uint8_t* node  = start_node;
    while (node != nullptr) {
        ++count;
        if (capture_out != nullptr && count <= kS6MirrorMaxSiblings) {
            capture_out->push_back(node);
        }

        uint8_t* const next = *reinterpret_cast<uint8_t**>(node + render_rva::kGuiObjNextSiblingOff);
        if (next != nullptr) {
            _mm_prefetch(reinterpret_cast<const char*>(next),          _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(next + 0x80u),  _MM_HINT_T0);
            _mm_prefetch(reinterpret_cast<const char*>(next + 0x100u), _MM_HINT_T0);
        }

        if (ctx.metrics) {
            ++ctx.metrics->nodes_visited;
        }

        auto* const vt = *reinterpret_cast<uintptr_t**>(node);

        uint8_t visible = 0u;
        const uintptr_t f_vis = vt[0x78 / 8];
        if (f_vis == cb.fn_is_visible && cb.fn_is_visible != 0u) {
            visible = node[render_rva::kGuiObjVisibleOff];
        } else {
            using VisFn = uint8_t(__fastcall*)(void*);
            visible = reinterpret_cast<VisFn>(f_vis)(node);
        }

        uint8_t* const first_child = *reinterpret_cast<uint8_t**>(node + render_rva::kGuiObjFirstChildOff);
        bool has_vis_children = false;
        if (first_child != nullptr) {
            const uintptr_t f_cvis = vt[render_rva::kGuiObjVfnChildrenVis / 8];
            if (f_cvis == cb.fn_children_vis && cb.fn_children_vis != 0u) {
                has_vis_children = (node[render_rva::kGuiObjChildrenVisOff] != 0u);
            } else if (f_cvis == cb.fn_ret_true && cb.fn_ret_true != 0u) {
                has_vis_children = true;
            } else {
                using VisFn = uint8_t(__fastcall*)(void*);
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

        const float tx = parent_tx + *reinterpret_cast<const float*>(node + render_rva::kGuiObjLocalPosOff);
        const float ty = parent_ty + *reinterpret_cast<const float*>(node + render_rva::kGuiObjLocalPosOff + 4u);
        *reinterpret_cast<float*>(node + render_rva::kGuiObjGlobalPosOff)       = tx;
        *reinterpret_cast<float*>(node + render_rva::kGuiObjGlobalPosOff + 4u)  = ty;

        if (visible != 0u) {
            s6_emit_visible_gui_node(ctx, node, vt, clip_rect, first_breaks_clip);
        }

        if (has_vis_children) {
            s6_recurse_gui_children(ctx, node, tx, ty, clip_rect);
        }

        node = *reinterpret_cast<uint8_t**>(node + render_rva::kGuiObjNextSiblingOff);
    }

    if (out_count != nullptr) {
        *out_count = count;
    }
}

static void s6_collect_subtree_flat(
    const S6GuiCollectCtx& ctx,
    float                  parent_tx,
    float                  parent_ty,
    const S6SiblingMirror& m,
    const int32_t*         clip_rect)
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
    DepthFrame stack[kS6SubtreeMaxDepth + 4u];
    uint32_t depth = 0u;
    stack[0].end_idx           = count;
    stack[0].tx                = parent_tx;
    stack[0].ty                = parent_ty;
    stack[0].has_clip          = (clip_rect != nullptr);
    if (clip_rect != nullptr) {
        std::memcpy(stack[0].clip_buf, clip_rect, 16);
    }
    stack[0].first_breaks_clip = (s6_gui_clip_mode(m.sub_nodes[0].node) == 2);

    const S6FlatGuiNode* const nodes = m.sub_nodes.data();
    const uint8_t* const       masks = m.sub_vis_mask.data();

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
            using VisFn = uint8_t(__fastcall*)(void*);
            visible = reinterpret_cast<VisFn>(vt[0x78 / 8])(node);
        }

        bool has_vis_children = ((vm & 0x02u) != 0u);
        if ((vm & 0x08u) != 0u) {
            using VisFn = uint8_t(__fastcall*)(void*);
            has_vis_children = (reinterpret_cast<VisFn>(vt[render_rva::kGuiObjVfnChildrenVis / 8])(node) != 0u);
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

        const float tx = cur.tx + *reinterpret_cast<const float*>(node + render_rva::kGuiObjLocalPosOff);
        const float ty = cur.ty + *reinterpret_cast<const float*>(node + render_rva::kGuiObjLocalPosOff + 4u);
        *reinterpret_cast<float*>(node + render_rva::kGuiObjGlobalPosOff)       = tx;
        *reinterpret_cast<float*>(node + render_rva::kGuiObjGlobalPosOff + 4u)  = ty;

        if (visible != 0u) {
            s6_emit_visible_gui_node(ctx, node, vt, cur_clip, cur.first_breaks_clip);
        }

        const uint32_t sub_end = nodes[i].subtree_end;
        if (has_vis_children && (i + 1u) < sub_end && (depth + 1u) < (kS6SubtreeMaxDepth + 4u)) {
            DepthFrame& child_f = stack[depth + 1u];
            child_f.end_idx = sub_end;
            child_f.tx      = tx;
            child_f.ty      = ty;
            const int32_t clip_mode = s6_gui_clip_mode(node);
            if (clip_mode == 2) {
                child_f.has_clip = false;
            } else if (clip_mode == 1) {
                child_f.has_clip = true;
                std::memcpy(child_f.clip_buf, node + render_rva::kGuiObjScissorOff, 16);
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
            child_f.first_breaks_clip = (s6_gui_clip_mode(nodes[i + 1u].node) == 2);
            ++depth;
            ++i;
        } else {
            i = sub_end;
        }
    }
}

static void s6_collect_render_list(
    const S6GuiCollectCtx& ctx,
    float                  parent_tx,
    float                  parent_ty,
    uint8_t*               first_node,
    const int32_t*         clip_rect)
{
    const bool first_breaks_clip = (s6_gui_clip_mode(first_node) == 2);
    S6SiblingMirrorTable* const tbl = ctx.mirrors;
    uint8_t* const parent = *reinterpret_cast<uint8_t**>(first_node + render_rva::kGuiObjParentOff);
    const bool can_mirror =
        (tbl != nullptr) &&
        (parent != nullptr) &&
        (*reinterpret_cast<uint8_t**>(parent + render_rva::kGuiObjFirstChildOff) == first_node);

    if (can_mirror) {
        size_t slot = kS6MaxSiblingMirrors;
        if (tbl->active_count.load(std::memory_order_relaxed) > 0u) {
            for (size_t k = 0; k < kS6MaxSiblingMirrors; ++k) {
                if (tbl->parents[k] == parent) {
                    slot = k;
                    break;
                }
            }
        }

        if (slot < kS6MaxSiblingMirrors) {
            S6SiblingMirror& m = tbl->slots[slot];
            const uint64_t cur_epoch     = tbl->dirty_epoch[slot].load(std::memory_order_relaxed);
            const uint64_t cur_sub_epoch = tbl->subtree_dirty_epoch[slot].load(std::memory_order_relaxed);
            uint8_t* const cur_tail      = *reinterpret_cast<uint8_t**>(parent + render_rva::kGuiObjLastChildOff);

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
                        s6_recount_active_mirrors(*tbl);
                    } else if (s6_build_subtree_snapshot(first_node, m.sub_nodes)) {
                        const uint32_t sn = static_cast<uint32_t>(m.sub_nodes.size());
                        if (sn < kS6MirrorMinSiblings) {
                            tbl->parents[slot] = nullptr;
                            m.parent           = nullptr;
                            m.valid            = false;
                            m.subtree_valid    = false;
                            m.siblings.clear();
                            m.sub_nodes.clear();
                            s6_recount_active_mirrors(*tbl);
                            s6_collect_render_list_tail(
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
                        s6_recount_active_mirrors(*tbl);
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
                        s6_prescan_subtree_slice(m.sub_nodes.data(), m.sub_vis_mask.data(), 0u, sn, *ctx.cb);
                    }
                    s6_collect_subtree_flat(ctx, parent_tx, parent_ty, m, clip_rect);
                    return;
                }
            }

            if (m.valid &&
                m.built_epoch == cur_epoch &&
                m.head == first_node &&
                m.tail == cur_tail &&
                m.siblings.size() >= kS6MirrorMinSiblings)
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
                    s6_prescan_siblings_slice(m.siblings.data(), m.vis_mask.data(), 0u, n, *ctx.cb);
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
                        using VisFn = uint8_t(__fastcall*)(void*);
                        visible = reinterpret_cast<VisFn>(vt[0x78 / 8])(node);
                    }

                    bool has_vis_children = ((vm & 0x02u) != 0u);
                    if ((vm & 0x08u) != 0u) {
                        using VisFn = uint8_t(__fastcall*)(void*);
                        has_vis_children = (reinterpret_cast<VisFn>(vt[render_rva::kGuiObjVfnChildrenVis / 8])(node) != 0u);
                    }

                    if (visible == 0u && !has_vis_children) {
                        if (ctx.metrics) {
                            ++ctx.metrics->nodes_skipped;
                        }
                        continue;
                    }

                    const float tx = parent_tx + *reinterpret_cast<const float*>(node + render_rva::kGuiObjLocalPosOff);
                    const float ty = parent_ty + *reinterpret_cast<const float*>(node + render_rva::kGuiObjLocalPosOff + 4u);
                    *reinterpret_cast<float*>(node + render_rva::kGuiObjGlobalPosOff)       = tx;
                    *reinterpret_cast<float*>(node + render_rva::kGuiObjGlobalPosOff + 4u)  = ty;

                    if (visible != 0u) {
                        s6_emit_visible_gui_node(ctx, node, vt, clip_rect, first_breaks_clip);
                    }

                    if (has_vis_children) {
                        s6_recurse_gui_children(ctx, node, tx, ty, clip_rect);
                    }

                    if (tbl->dirty_epoch[slot].load(std::memory_order_relaxed) != cur_epoch) {
                        ++tbl->reentrant_bails;
                        m.valid = false;
                        uint8_t* const next_live = *reinterpret_cast<uint8_t**>(node + render_rva::kGuiObjNextSiblingOff);
                        if (next_live != nullptr) {
                            s6_collect_render_list_tail(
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
                s6_collect_render_list_tail(
                    ctx, parent_tx, parent_ty, first_node, first_breaks_clip,
                    clip_rect, nullptr, nullptr);
                return;
            }

            m.valid = false;
            m.siblings.clear();
            uint32_t captured = 0u;
            s6_collect_render_list_tail(
                ctx, parent_tx, parent_ty, first_node, first_breaks_clip,
                clip_rect, &m.siblings, &captured);

            const uint64_t post_epoch = tbl->dirty_epoch[slot].load(std::memory_order_relaxed);
            uint8_t* const post_head  = *reinterpret_cast<uint8_t**>(parent + render_rva::kGuiObjFirstChildOff);
            uint8_t* const post_tail  = *reinterpret_cast<uint8_t**>(parent + render_rva::kGuiObjLastChildOff);

            if (captured > tbl->max_siblings_seen) {
                tbl->max_siblings_seen = captured;
            }
            if (captured < kS6MirrorMinSiblings) {
                tbl->parents[slot] = nullptr;
                m.parent           = nullptr;
                m.valid            = false;
                m.subtree_valid    = false;
                m.siblings.clear();
                m.sub_nodes.clear();
                s6_recount_active_mirrors(*tbl);
            } else if (post_epoch == cur_epoch &&
                       post_head == first_node &&
                       captured <= kS6MirrorMaxSiblings &&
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
    s6_collect_render_list_tail(
        ctx, parent_tx, parent_ty, first_node, first_breaks_clip,
        clip_rect, nullptr, &sib_count);

    if (can_mirror && sib_count >= kS6MirrorMinSiblings) {
        if (sib_count > tbl->max_siblings_seen) {
            tbl->max_siblings_seen = sib_count;
        }
        s6_promote_mirror_slot(*tbl, parent, sib_count);
    }
}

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

struct S6GuiFilterJob {
    uint8_t* const*       elems;
    int32_t               count;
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
        g_s6.exe_base + render_rva::kInGameIdlerPtr);
    if (!idler) return false;
    return (*reinterpret_cast<const uint8_t*>(g_s6.exe_base + render_rva::kInMidTickRenderFlag) != 0u) &&
           (*reinterpret_cast<const uint8_t*>(g_s6.exe_base + render_rva::kInMidTickRenderFlag2) != 0u);
}

static inline bool s6_read_window_active() noexcept {
    if (!g_s6.exe_base) return true;
    auto* const gfx = *reinterpret_cast<const uint8_t* const*>(
        g_s6.exe_base + render_rva::kGraphicsPtr);
    if (gfx && gfx[render_rva::kGraphicsActiveOff] == 0u) {
        return false;
    }

    auto* const sdl_dev = *reinterpret_cast<const uint8_t* const*>(
        g_s6.exe_base + render_rva::kSdlVideoDevicePtr);
    if (sdl_dev != nullptr) {
        auto* const sdl_win = *reinterpret_cast<const uint8_t* const*>(
            sdl_dev + render_rva::kSdlDevWindowsOff);
        if (sdl_win != nullptr) {
            const uint32_t flags = *reinterpret_cast<const uint32_t*>(
                sdl_win + render_rva::kSdlWinFlagsOff);
            if ((flags & 0x40u) != 0u) { // SDL_WINDOW_MINIMIZED
                return false;
            }
            auto* const drv = *reinterpret_cast<const uint8_t* const*>(
                sdl_win + render_rva::kSdlWinDriverDataOff);
            if (drv != nullptr) {
                HWND hwnd = *reinterpret_cast<HWND const*>(
                    drv + render_rva::kSdlWinDataHwndOff);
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

    if ((GetQueueStatus(QS_INPUT | QS_HOTKEY) & 0xFFFFu) != 0u) {
        g_s6.cached_input_active = true;
        return true;
    }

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

static bool s6_check_cam_control_keys() noexcept {
    if (!g_s6.main_hwnd || GetForegroundWindow() != g_s6.main_hwnd) {
        g_s6.cached_cam_key_active = false;
        return false;
    }
    const uint64_t now_ms = GetTickCount64();
    if (g_s6.last_cam_key_poll_ms != 0u && (now_ms - g_s6.last_cam_key_poll_ms) < 16u) {
        return g_s6.cached_cam_key_active;
    }
    g_s6.last_cam_key_poll_ms = now_ms;

    static constexpr int kCamKeys[] = {
        VK_RBUTTON, VK_MBUTTON,
        'W', 'A', 'S', 'D', 'Q', 'E',
        VK_UP, VK_DOWN, VK_LEFT, VK_RIGHT,
        VK_OEM_PLUS, VK_OEM_MINUS, VK_ADD, VK_SUBTRACT
    };
    for (int vk : kCamKeys) {
        if ((GetAsyncKeyState(vk) & 0x8000) != 0) {
            g_s6.cached_cam_key_active = true;
            return true;
        }
    }
    g_s6.cached_cam_key_active = false;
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
        g_s6.exe_base + render_rva::kInGameIdlerPtr);
    in.has_idler = (idler != nullptr);
    if (idler != nullptr) {
        in.exiting =
            ((idler[render_rva::kIdlerExitingOff] |
              idler[render_rva::kIdlerExitingOff + 1u] |
              idler[render_rva::kIdlerExitingOff + 2u]) != 0u);
        in.viewed_system_id = *reinterpret_cast<const int32_t*>(idler + render_rva::kIdlerViewedSysOff);
        in.game_speed       = *reinterpret_cast<const int32_t*>(idler + render_rva::kIdlerGameSpeedOff);
        in.game_paused      = idler[render_rva::kIdlerGamePausedOff];
        std::memcpy(in.cam_vp,  idler + render_rva::kIdlerCamVpOff,  sizeof(in.cam_vp));
        std::memcpy(in.cam_pos, idler + render_rva::kIdlerCamPosOff, sizeof(in.cam_pos));
        g_s6.diag_last_viewed_sys = in.viewed_system_id;
        g_s6.diag_last_speed      = in.game_speed;
        g_s6.diag_last_paused     = in.game_paused;
    }

    if (in.window_active && in.has_idler && !in.exiting &&
        g_s6.fast_hz >= 0 &&
        in.game_paused == 0u && in.game_speed >= 3) {
        in.user_input_active = s6_check_user_input_active();
        if (in.user_input_active) {
            ++g_s6.input_active_events;
        }
    }

    // Trigger S6R7 smooth-interact burst ONLY on real system-switch or perceptible user-driven
    // camera motion (excluding sub-pixel lerp tail & passive entity lock-on / fleet-follow!).
    if (g_s6.enable_smooth_interact && in.window_active && in.has_idler && !in.exiting) {
        const int32_t lock_type = *reinterpret_cast<const int32_t*>(idler + kV314IdlerCamLockTypeOff);
        const int32_t lock_id   = *reinterpret_cast<const int32_t*>(idler + kV314IdlerCamLockIdOff);
        const bool cam_locked   = (lock_type != 10 && lock_id != -1);

        if (cam_locked && in.game_paused == 0u && in.game_speed >= 3) {
            if (s6_check_cam_control_keys()) {
                const int64_t target = now_qpc + g_s6.cam_input_grace_qpc;
                if (target > g_s6.cam_input_until_qpc) {
                    g_s6.cam_input_until_qpc = target;
                }
            }
        }
        const bool cam_input_active  = (now_qpc < g_s6.cam_input_until_qpc);
        const bool focused_or_inside = s6_is_window_focused_or_cursor_inside(nullptr);
        bool is_sys_switch           = false;
        bool perceptible_cam_moved   = false;
        bool lock_suppressed         = false;

        if (s6_eval_smooth_cam_trigger(
                now_qpc,
                g_s6.smooth_cam_sample_period_qpc,
                in.viewed_system_id,
                in.cam_vp,
                in.cam_pos,
                focused_or_inside,
                cam_locked,
                cam_input_active,
                &g_s6.smooth_cam_initialized,
                &g_s6.smooth_last_viewed_sys,
                g_s6.smooth_last_vp,
                g_s6.smooth_last_pos,
                &g_s6.smooth_last_sample_qpc,
                &is_sys_switch,
                &perceptible_cam_moved,
                &lock_suppressed)) {
            s6_bump_smooth_interact(now_qpc, is_sys_switch);
        }
        if (perceptible_cam_moved) {
            ++g_s6.cam_change_events;
        }
        if (lock_suppressed) {
            ++g_s6.smooth_lock_suppressed;
        }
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

// S6R1t1..t5: Bounded O(1) CGuiObject tree-mutator hooks
void __fastcall detour_gui_obj_dtor(void* self) {
    if (self != nullptr && g_s6.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        s6_mirror_invalidate_node(g_s6.sibling_mirrors, self, false, true);
    }
    g_s6.orig_gui_dtor(self);
}

uint8_t __fastcall detour_gui_obj_unlink(void* self) {
    if (self != nullptr && g_s6.sibling_mirrors.active_count.load(std::memory_order_relaxed) > 0u) {
        s6_mirror_invalidate_node(g_s6.sibling_mirrors, self, false, false);
    }
    return g_s6.orig_gui_unlink(self);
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

// S6R1 / S6R1v4: CGuiGraphics::CollectRenderObjects (0x01816f70)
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

// S6R2a: CMapIconManager::CullIcons (0x012b67f0)
void __fastcall detour_cull_icons(void* mgr) {
    ++g_s6.cull_icons_calls;
    if (!mgr) return;

    if (*reinterpret_cast<const uint8_t*>(
            g_s6.exe_base + render_rva::kCullIconsDebugFlag) != 0u) {
        g_s6.orig_cull_icons(mgr);
        return;
    }

    auto* const m = static_cast<uint8_t*>(mgr);
    const int32_t count = *reinterpret_cast<const int32_t*>(m + render_rva::kMgrAllIconsOff + 0x14u);
    if (count <= 0) return;

    auto* const* const icons = *reinterpret_cast<uint8_t* const* const*>(m + render_rva::kMgrAllIconsOff + 0x08u);
    if (!icons) return;

    S6CullIconsMetrics met{};
    s6_cull_icons_core(icons, count, g_s6.cull_scratch, g_s6.cull_cb, &met);
    g_s6.cull_icons_scanned     += met.icons_scanned;
    g_s6.cull_gal_skipped       += met.gal_icons_skipped;
    g_s6.cull_clusters_applied  += met.clusters_applied;
    g_s6.cull_singletons_elided += met.singletons_elided;
}

// S6R2b: CMapIconManager::Update (0x012b60e0, (void* mgr, float dt))
void __fastcall detour_map_icon_mgr_update(void* mgr, float dt) {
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

    g_s6.orig_map_icon_update(mgr, dt);
    g_s6.pace_state.last_icon_update_qpc = s6_qpc_now();
}

// S6R6a: CMapIconManager::UpdateGalacticObjIcons (0x012b8580)
void __fastcall detour_update_gal_obj_icons(void* mgr) {
    ++g_s6.gal_icons_calls;
    if (mgr != nullptr) {
        auto* const idler = *reinterpret_cast<const uint8_t* const*>(
            g_s6.exe_base + render_rva::kInGameIdlerPtr);
        if (idler != nullptr) {
            const int32_t viewed_sys = *reinterpret_cast<const int32_t*>(
                idler + render_rva::kIdlerViewedSysOff);
            const int32_t gal_count = *reinterpret_cast<const int32_t*>(
                static_cast<const uint8_t*>(mgr) + render_rva::kMgrGalIconsOff + 0x14u);
            if (viewed_sys != -1 && gal_count == 0) {
                ++g_s6.gal_icons_sysview_skip;
                return;
            }
        }
    }
    g_s6.orig_update_gal_ic(mgr);
}

// S6R6b+c: UpdateIconArray<CGalacticObjectMapIcon> (0x012ba250)
void __fastcall detour_update_gal_icon_array(void* gal_icons_p, void* pool_p, void* all_icons_p) {
    if (!gal_icons_p || !pool_p || !all_icons_p) {
        g_s6.orig_update_gal_arr(gal_icons_p, pool_p, all_icons_p);
        return;
    }

    auto* const gal_arr  = static_cast<uint8_t*>(gal_icons_p);
    auto* const pool_arr = static_cast<uint8_t*>(pool_p);
    auto* const all_arr  = static_cast<uint8_t*>(all_icons_p);
    auto* const mgr      = gal_arr - render_rva::kMgrGalIconsOff;

    if (pool_arr != mgr + render_rva::kMgrGalPoolOff || all_arr != mgr + render_rva::kMgrAllIconsOff) {
        g_s6.orig_update_gal_arr(gal_icons_p, pool_p, all_icons_p);
        return;
    }

    auto* const idler = *reinterpret_cast<const uint8_t* const*>(
        g_s6.exe_base + render_rva::kInGameIdlerPtr);
    const int32_t viewed_sys = idler
        ? *reinterpret_cast<const int32_t*>(idler + render_rva::kIdlerViewedSysOff)
        : -1;

    int32_t gal_count = *reinterpret_cast<int32_t*>(gal_arr + 0x14u);
    auto**  gal_data  = *reinterpret_cast<void***>(gal_arr + 0x08u);

    // Phase 1A: Solar-System Entry fast bulk prune (O(N) all_icons compaction)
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
                    all_data, all_cnt, g_s6.exe_base + render_rva::kGalObjMapIconVtable);
                *reinterpret_cast<int32_t*>(all_arr + 0x14u) = new_cnt;
            }
            ++g_s6.gal_arr_sys_bulk_prunes;
        }
        return;
    }

    // Phase 1B: Galaxy View prune (O(N) batch compaction of all_icons)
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

    // Phase 2: Off-screen viewport gating for parallel vfn+0x10 (0x012cbd80) & serial vfn+0x18 (0x012cbe00)
    const bool grid_active = (*reinterpret_cast<const int32_t*>(mgr + render_rva::kMgrGridActiveOff) != 0);
    g_s6.gal_active_scratch.clear();
    if (g_s6.gal_active_scratch.capacity() < static_cast<size_t>(gal_count)) {
        g_s6.gal_active_scratch.reserve(static_cast<size_t>(gal_count));
    }

    uint64_t offscreen_cnt = 0;
    for (int32_t i = 0; i < gal_count; ++i) {
        auto* const icon = static_cast<uint8_t*>(gal_data[i]);
        if (!icon) continue;
        const auto* pos = reinterpret_cast<const float*>(icon + render_rva::kIconPosOff);
        const bool pos_uninit = (pos[0] == 0.0f && pos[1] == 0.0f && pos[2] == 0.0f);
        if (!grid_active || pos_uninit || g_s6.fn_is_pos_on_screen(mgr, pos) != 0u) {
            g_s6.gal_active_scratch.push_back(icon);
        } else {
            // Mark force_full_update (+0x812 in v3.14) so frame 1 back on-screen updates immediately
            icon[render_rva::kIconForceFullUpdOff] = 1u;
            ++offscreen_cnt;
        }
    }

    g_s6.gal_arr_offscreen_skip += offscreen_cnt;
    const int32_t active_cnt = static_cast<int32_t>(g_s6.gal_active_scratch.size());
    g_s6.gal_arr_onscreen_run += static_cast<uint64_t>(active_cnt);
    if (active_cnt <= 0) {
        return;
    }

    if (active_cnt == 1) {
        auto* const icon = static_cast<uint8_t*>(g_s6.gal_active_scratch[0]);
        if (icon[render_rva::kIconNeedsUpdateOff] != 0u) {
            auto* const vt = *reinterpret_cast<uintptr_t**>(icon);
            using UpdateParFn = void(__fastcall*)(void*);
            reinterpret_cast<UpdateParFn>(vt[0x10 / 8])(icon);
        }
    } else {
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

        const int32_t raw_thr = *reinterpret_cast<const int32_t*>(
            g_s6.exe_base + render_rva::kNumTaskThreads);
        const int32_t num_thr = (raw_thr > 0) ? raw_thr : 1;
        const int32_t grain   = ((active_cnt / num_thr) + 1 > 1) ? ((active_cnt / num_thr) + 1) : 1;
        const int32_t range3[3] = { 0, active_cnt, grain };

        void* p_temp  = &temp_arr;
        void* out_ctx = nullptr;
        g_s6.fn_gal_icon_pfor(&out_ctx, range3, &p_temp);
        if (out_ctx != nullptr) {
            auto* const ctx_bytes = static_cast<uint8_t*>(out_ctx);
            g_s6.fn_wg_wait(ctx_bytes + 0x08u);
            g_s6.fn_wg_vec_dtor(ctx_bytes + 0x10u);
            g_s6.fn_crt_free_sz(out_ctx, 0x140u);
        }
    }

    // Run serial vfn+0x18 (0x012cbe00) ONLY on compact on-screen icons with byte[+0x7c] != 0
    for (int32_t i = 0; i < active_cnt; ++i) {
        auto* const icon = static_cast<uint8_t*>(g_s6.gal_active_scratch[static_cast<size_t>(i)]);
        if (icon[render_rva::kIconNeedsUpdateOff] != 0u) {
            auto* const vt = *reinterpret_cast<uintptr_t**>(icon);
            using UpdateMainFn = void(__fastcall*)(void*);
            reinterpret_cast<UpdateMainFn>(vt[0x18 / 8])(icon);
        }
    }
}

// S6R3a: CGui::HandleInput (0x01819c20) — instant event-driven wake + minimized/MidTick skip
void __fastcall detour_gui_handle_input(void* gui, void* mouse, void* arg3, void* events) {
    ++g_s6.handle_input_calls;
    const int32_t evt_count = events
        ? *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(events) + render_rva::kGuiEventsCountOff)
        : 0;

    // Any queued input event restores native render FPS grace cleanly (S6R5),
    // WITHOUT triggering S6R7 smooth-interact tick deferral (Board #137).
    if (evt_count > 0) {
        const int64_t now = s6_qpc_now();
        g_s6.pace_state.input_grace_until_qpc = now + g_s6.pace_state.grace_qpc;
        g_s6.pregate_cache_tsc                = 0u;
        g_s6.pregate_cached_allow             = true;
        ++g_s6.handle_input_evt_wakes;

        if (g_s6.enable_smooth_interact) {
            POINT cur_pt{};
            const bool got_pt = (GetCursorPos(&cur_pt) != 0);
            const bool cursor_same =
                got_pt && g_s6.evt_cursor_initialized &&
                (cur_pt.x == g_s6.last_evt_cursor_pos.x) &&
                (cur_pt.y == g_s6.last_evt_cursor_pos.y);
            if (evt_count > 1 || cursor_same || !g_s6.evt_cursor_initialized || !got_pt) {
                const int64_t target = now + g_s6.cam_input_grace_qpc;
                if (target > g_s6.cam_input_until_qpc) {
                    g_s6.cam_input_until_qpc = target;
                }
            }
            if (got_pt) {
                g_s6.last_evt_cursor_pos    = cur_pt;
                g_s6.evt_cursor_initialized = true;
            }
        }
    } else if (gui != nullptr) {
        auto* const g = static_cast<uint8_t*>(gui);
        const bool minimized = !s6_read_window_active();
        if (minimized) {
            *reinterpret_cast<uint64_t*>(g + render_rva::kGuiClearQwordOff) = 0u;
            *reinterpret_cast<uint32_t*>(g + render_rva::kGuiClearDwordOff) = 0u;
            g[render_rva::kGuiClearFlagAOff] = 0u;
            g[render_rva::kGuiClearFlagBOff] = 0u;
            ++g_s6.handle_input_min_skip;
            return;
        }

        const bool has_hover_or_focus =
            (*reinterpret_cast<const uint64_t*>(g + render_rva::kGuiClearQwordOff)  != 0u) ||
            (*reinterpret_cast<const uint32_t*>(g + render_rva::kGuiClearDwordOff)  != 0u) ||
            (*reinterpret_cast<const uint64_t*>(g + render_rva::kGuiFocusedElemOff) != 0u);

        if (g_s6.in_midtick_frame) {
            if (!has_hover_or_focus) {
                g[render_rva::kGuiClearFlagAOff] = 0u;
                g[render_rva::kGuiClearFlagBOff] = 0u;
                ++g_s6.handle_input_mid_skip;
                return;
            }
        } else if (g_s6.enable_render_pace && g_s6.fast_hz >= 0) {
            const int64_t now = s6_qpc_now();
            const S6PaceDecision dec = s6_eval_live_pace(now);
            if (dec.should_pace_ff &&
                (g_s6.fast_hz == 0 ||
                 (now - g_s6.pace_state.last_rendered_qpc) < g_s6.pace_interval_qpc)) {
                g[render_rva::kGuiClearFlagAOff] = 0u;
                g[render_rva::kGuiClearFlagBOff] = 0u;
                ++g_s6.handle_input_ff_skip;
                return;
            }
        }
    }
    g_s6.orig_gui_handle_in(gui, mouse, arg3, events);
}

// S6R3b-v2: Mid-function replacement of CGui::HandleInput widget scan loop (0x0181a310..0x0181a37d)
static void* __fastcall v314_s6_gui_update_elements_entry(void* gui_self, void* mouse) {
    ++g_s6.gui_loop_calls;
    if (!gui_self) return nullptr;
    auto* const self = static_cast<const uint8_t*>(gui_self);
    auto* const* const elems = *reinterpret_cast<uint8_t* const* const*>(self + render_rva::kGuiElemsDataOff);
    const int32_t count = *reinterpret_cast<const int32_t*>(self + render_rva::kGuiElemsCountOff);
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
            g_s6.exe_base + render_rva::kGuiRetVoid,
            g_s6.exe_base + render_rva::kGuiRetFalse,
            &scanned,
            &dev38,
            &devd0);
    } else {
        focus = s6_gui_update_elements_core(
            elems,
            count,
            mouse,
            g_s6.exe_base + render_rva::kGuiRetVoid,
            g_s6.exe_base + render_rva::kGuiRetFalse,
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

// S6R5a: CApplication::UpdateOneFrame (0x01669890)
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

// S6R5b: CInGameIdler::Render (0x006f4bd0, 1-arg CInGameIdler*)
// Preserves CGameIdler::Render (0x001e64b0) alt-tab recovery AND enforces a periodic
// D3D11/Gfx command-queue drain floor (4 Hz minimized / 2 Hz fast_hz==0).
void __fastcall detour_ingame_idler_render(void* idler) {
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
    mts_poll_periodic_maint();
    g_s6.orig_ingame_render(idler);
    g_s6.in_outer_render  = prev_outer;
    g_s6.pace_state.last_rendered_qpc = s6_qpc_now();
    ++g_s6.rendered_since_tick;
}

// S6R7: CInGameIdler::UpdateTickSpeed (0x006fd2f0) — cumulative per-frame simulation budget
uint8_t __fastcall detour_update_tick_speed(void* idler_p, float dt) {
    if (!g_s6.enable_smooth_interact || idler_p == nullptr) {
        return g_s6.orig_update_tick_spd(idler_p, dt);
    }

    auto* const idler = static_cast<const uint8_t*>(idler_p);
    auto* const gs = *reinterpret_cast<const uint8_t* const*>(
        g_s6.exe_base + render_rva::kGameStatePtr);
    const int32_t  num_players = gs ? *reinterpret_cast<const int32_t*>(gs + 0x24u) : 1;
    const uint32_t cur_subtick = gs
        ? static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(gs + kV314GameStateSubTickOff))
        : 0u;
    const bool upcoming_is_day_tick = (gs != nullptr) && ((cur_subtick % 10u) == 9u);

    const int64_t t_start = s6_qpc_now();
    if (t_start < g_s6.smooth_until_qpc) {
        if (s6_smooth_budget_should_defer(
                t_start,
                g_s6.smooth_until_qpc,
                g_s6.smooth_frame_period_qpc,
                g_s6.smooth_tick_budget_qpc,
                (num_players <= 1),
                s6_read_window_active(),
                idler[render_rva::kIdlerGamePausedOff],
                *reinterpret_cast<const int32_t*>(idler + render_rva::kIdlerGameSpeedOff),
                idler[render_rva::kIdlerInMidTickOff],
                upcoming_is_day_tick,
                &g_s6.smooth_budget_win_active,
                &g_s6.smooth_budget_win_start_qpc,
                &g_s6.smooth_sim_used_qpc,
                &g_s6.smooth_ticks_in_window,
                g_s6.enable_render_pace ? g_s6.rendered_since_tick : 1u,
                g_s6.smooth_est_subtick_qpc,
                g_s6.smooth_last_day_tick_qpc)) {
            ++g_s6.smooth_ticks_deferred;
            return 0u;
        }
    } else {
        g_s6.smooth_budget_win_active = false;
        g_s6.smooth_sim_used_qpc      = 0;
        g_s6.smooth_ticks_in_window   = 0u;
    }

    const uint8_t ran = g_s6.orig_update_tick_spd(idler_p, dt);
    if (ran != 0u) {
        const int64_t t_end   = s6_qpc_now();
        const int64_t tick_dt = (t_end > t_start) ? (t_end - t_start) : 0;
        s6_smooth_budget_record_tick(
            t_start,
            tick_dt,
            upcoming_is_day_tick,
            &g_s6.smooth_budget_win_active,
            &g_s6.smooth_budget_win_start_qpc,
            &g_s6.smooth_sim_used_qpc,
            &g_s6.smooth_ticks_in_window,
            &g_s6.smooth_est_subtick_qpc,
            &g_s6.smooth_last_day_tick_qpc);
        g_s6.last_tick_qpc       = t_end;
        g_s6.rendered_since_tick = 0u;
    }
    return ran;
}

static bool s6_install_gui_loop_patch(uintptr_t exe_base) {
    const uintptr_t patch_site  = exe_base + render_rva::kGuiHandleInputLoop;
    const uintptr_t resume_addr = exe_base + render_rva::kGuiHandleInputResume;

    void* const stub_mem = mts_alloc_near_exec(patch_site, 64);
    if (!stub_mem) {
        return false;
    }

    auto* const stub = static_cast<uint8_t*>(stub_mem);
    size_t pos = 0;

    // mov rcx, rsi              (48 89 F1)  -> CGui*
    stub[pos++] = 0x48; stub[pos++] = 0x89; stub[pos++] = 0xF1;
    // mov rdx, r12              (4C 89 E2)  -> mouse (verified live in r12!)
    stub[pos++] = 0x4C; stub[pos++] = 0x89; stub[pos++] = 0xE2;
    // sub rsp, 0x20             (48 83 EC 20)
    stub[pos++] = 0x48; stub[pos++] = 0x83; stub[pos++] = 0xEC; stub[pos++] = 0x20;
    // mov rax, imm64            (48 B8 <addr>)
    const uintptr_t fn_addr = reinterpret_cast<uintptr_t>(&v314_s6_gui_update_elements_entry);
    stub[pos++] = 0x48; stub[pos++] = 0xB8;
    std::memcpy(stub + pos, &fn_addr, 8); pos += 8;
    // call rax                  (FF D0)
    stub[pos++] = 0xFF; stub[pos++] = 0xD0;
    // add rsp, 0x20             (48 83 C4 20)
    stub[pos++] = 0x48; stub[pos++] = 0x83; stub[pos++] = 0xC4; stub[pos++] = 0x20;
    // mov r13, rax              (49 89 C5)  -> focus_cand (tested at 0x0181a37d)
    stub[pos++] = 0x49; stub[pos++] = 0x89; stub[pos++] = 0xC5;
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
            exe_base + render_rva::kGuiHandleInputLoop,
            render_rva::kSigGuiHandleInputLoop,
            patch,
            sizeof(patch))) {
        return false;
    }

    g_s6.gui_loop_stub    = stub_mem;
    g_s6.gui_loop_patched = true;
    return true;
}

static bool s6_install_dblclick_iat_hook(const MtContext& ctx) {
    HMODULE mod = ctx.exe_module ? ctx.exe_module : reinterpret_cast<HMODULE>(ctx.exe_base);
    if (!mod) return false;

    void* orig_fn = nullptr;
    if (!iat_patch(
            mod,
            "USER32.dll",
            "GetDoubleClickTime",
            reinterpret_cast<void*>(&detour_get_double_click_time),
            &orig_fn)) {
        return false;
    }

    g_s6.exe_module           = mod;
    g_s6.orig_get_dblclick    = reinterpret_cast<GetDoubleClickTimeFn>(orig_fn);
    g_s6.iat_dblclick_patched = true;
    return true;
}

static void s6_restore_dblclick_iat_hook() {
    if (!g_s6.iat_dblclick_patched || !g_s6.exe_module || !g_s6.orig_get_dblclick) {
        return;
    }
    (void)iat_patch(
        g_s6.exe_module,
        "USER32.dll",
        "GetDoubleClickTime",
        reinterpret_cast<void*>(g_s6.orig_get_dblclick),
        nullptr);
    g_s6.iat_dblclick_patched = false;
}

} // namespace

// ============================================================================
// Verification Descriptor Table Export
// ============================================================================

size_t get_render_verify_table(const RenderHookVerifyEntry** out_entries) {
    if (out_entries) *out_entries = kRenderVerifyTable;
    return sizeof(kRenderVerifyTable) / sizeof(kRenderVerifyTable[0]);
}

// ============================================================================
// Zero-Hook Mid-Tick Render Pre-Gate Callback
// ============================================================================

bool s6_should_allow_midtick_render() noexcept {
    if (!g_s6.enabled || !g_s6.enable_render_pace || g_s6.in_outer_render) {
        return true;
    }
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

// ============================================================================
// Pure Testable Core Implementations
// ============================================================================

void s6_mirror_invalidate_node(
    S6SiblingMirrorTable& tbl,
    void*                 node_ptr,
    bool                  is_direct_parent_arg,
    bool                  destroy_node) noexcept
{
    if (!node_ptr || tbl.active_count.load(std::memory_order_relaxed) == 0u) {
        return;
    }

    auto* cur = static_cast<uint8_t*>(node_ptr);
    const bool has_subtree = (tbl.subtree_active_count.load(std::memory_order_relaxed) > 0u);
    const uint32_t max_hops = has_subtree ? (kS6SubtreeMaxDepth + 1u) : 1u;

    for (uint32_t hop = 0u; hop <= max_hops && cur != nullptr; ++hop) {
        for (size_t k = 0; k < kS6MaxSiblingMirrors; ++k) {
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
                    s6_recount_active_mirrors(tbl);
                }
                if (!has_subtree) {
                    return;
                }
                break;
            }
        }
        cur = *reinterpret_cast<uint8_t**>(cur + render_rva::kGuiObjParentOff);
    }
}

bool s6_build_subtree_snapshot(
    uint8_t*                    first_node,
    std::vector<S6FlatGuiNode>& out_nodes,
    uint32_t                    max_nodes,
    uint32_t                    max_depth)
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

        top.cur_node = *reinterpret_cast<uint8_t**>(n + render_rva::kGuiObjNextSiblingOff);

        const uint32_t my_idx = static_cast<uint32_t>(out_nodes.size());
        out_nodes.push_back({ n, my_idx + 1u, top.parent_idx });

        uint8_t* const child = *reinterpret_cast<uint8_t**>(n + render_rva::kGuiObjFirstChildOff);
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

void s6_prescan_subtree_slice(
    const S6FlatGuiNode*         nodes,
    uint8_t*                     vis_mask,
    uint32_t                     begin,
    uint32_t                     end,
    const S6GuiCollectCallbacks& cb)
{
    const uintptr_t fn_vis  = cb.fn_is_visible;
    const uintptr_t fn_cvis = cb.fn_children_vis;
    const uintptr_t fn_true = cb.fn_ret_true;

    for (uint32_t i = begin; i < end; ++i) {
        if (i + 16u < end) {
            const char* p = reinterpret_cast<const char*>(nodes[i + 16u].node);
            _mm_prefetch(p,          _MM_HINT_T0);
            _mm_prefetch(p + 0x80u,  _MM_HINT_T0);
            _mm_prefetch(p + 0x100u, _MM_HINT_T0);
        }

        const uint8_t* const node = nodes[i].node;
        const auto* const vt      = *reinterpret_cast<const uintptr_t* const*>(node);

        uint8_t mask = 0u;
        const uintptr_t f_v = vt[0x78 / 8];
        if (f_v == fn_vis && fn_vis != 0u) {
            if (node[render_rva::kGuiObjVisibleOff] != 0u) mask |= 0x01u;
        } else {
            mask |= 0x04u;
        }

        if (*reinterpret_cast<const uint8_t* const*>(node + render_rva::kGuiObjFirstChildOff) != nullptr) {
            const uintptr_t f_c = vt[render_rva::kGuiObjVfnChildrenVis / 8];
            if (f_c == fn_cvis && fn_cvis != 0u) {
                if (node[render_rva::kGuiObjChildrenVisOff] != 0u) mask |= 0x02u;
            } else if (f_c == fn_true && fn_true != 0u) {
                mask |= 0x02u;
            } else {
                mask |= 0x08u;
            }
        }
        vis_mask[i] = mask;
    }
}

void s6_prescan_siblings_slice(
    uint8_t* const*              siblings,
    uint8_t*                     vis_mask,
    uint32_t                     begin,
    uint32_t                     end,
    const S6GuiCollectCallbacks& cb)
{
    const uintptr_t fn_vis  = cb.fn_is_visible;
    const uintptr_t fn_cvis = cb.fn_children_vis;
    const uintptr_t fn_true = cb.fn_ret_true;

    for (uint32_t i = begin; i < end; ++i) {
        if (i + 16u < end) {
            const char* p = reinterpret_cast<const char*>(siblings[i + 16u]);
            _mm_prefetch(p,          _MM_HINT_T0);
            _mm_prefetch(p + 0x80u,  _MM_HINT_T0);
            _mm_prefetch(p + 0x100u, _MM_HINT_T0);
        }

        const uint8_t* const node = siblings[i];
        const auto* const vt      = *reinterpret_cast<const uintptr_t* const*>(node);

        uint8_t mask = 0u;
        const uintptr_t f_v = vt[0x78 / 8];
        if (f_v == fn_vis && fn_vis != 0u) {
            if (node[render_rva::kGuiObjVisibleOff] != 0u) mask |= 0x01u;
        } else {
            mask |= 0x04u;
        }

        if (*reinterpret_cast<const uint8_t* const*>(node + render_rva::kGuiObjFirstChildOff) != nullptr) {
            const uintptr_t f_c = vt[render_rva::kGuiObjVfnChildrenVis / 8];
            if (f_c == fn_cvis && fn_cvis != 0u) {
                if (node[render_rva::kGuiObjChildrenVisOff] != 0u) mask |= 0x02u;
            } else if (f_c == fn_true && fn_true != 0u) {
                mask |= 0x02u;
            } else {
                mask |= 0x08u;
            }
        }
        vis_mask[i] = mask;
    }
}

void s6_cull_icons_core(
    uint8_t* const*             icons,
    int32_t                     count,
    S6CullIconsScratch&         scratch,
    const S6CullIconsCallbacks& cb,
    S6CullIconsMetrics*         metrics)
{
    if (!icons || count <= 0) return;

    for (uint32_t g = 0; g < render_rva::kMapIconCullGroups; ++g) {
        scratch.buckets[g].clear();
    }

    uint64_t gal_skipped = 0;

    for (int32_t i = 0; i < count; ++i) {
        if (i + 4 < count) {
            _mm_prefetch(reinterpret_cast<const char*>(icons[i + 4]), _MM_HINT_T0);
        }
        uint8_t* const icon = icons[i];
        icon[render_rva::kIconClusteredOff] = 0u;

        auto* const vt = *reinterpret_cast<uintptr_t**>(icon);

        uint8_t should_cull = 0u;
        const uintptr_t f_sc = vt[0x60 / 8];
        if (f_sc == cb.fn_should_cull_fast && cb.fn_should_cull_fast != 0u) {
            should_cull = icon[0x10];
        } else {
            using ShouldCullFn = uint8_t(__fastcall*)(void*);
            should_cull = reinterpret_cast<ShouldCullFn>(f_sc)(icon);
        }
        if (should_cull == 0u) continue;

        const uintptr_t f_grp = vt[0x30 / 8];
        if (f_grp == cb.fn_gal_group_fast && cb.fn_gal_group_fast != 0u) {
            ++gal_skipped;
            continue;
        }
        using GetGroupFn = int32_t(__fastcall*)(void*);
        const uint32_t grp = static_cast<uint32_t>(reinterpret_cast<GetGroupFn>(f_grp)(icon));
        if (grp >= render_rva::kMapIconCullGroups) {
            ++gal_skipped;
            continue;
        }

        float rect[4] = {};
        using GetRectFn = void(__fastcall*)(void*, float*);
        reinterpret_cast<GetRectFn>(vt[0x40 / 8])(icon, rect);
        scratch.buckets[grp].push_back({ icon, rect[0], rect[1], rect[2], rect[3] });
    }

    if (metrics) {
        metrics->icons_scanned     += static_cast<uint64_t>(count);
        metrics->gal_icons_skipped += gal_skipped;
    }

    for (uint32_t g = 0; g < render_rva::kMapIconCullGroups; ++g) {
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
                    s6_recompute_cluster_bounds(c, b);
                    placed = true;
                    break;
                }
            }
            if (!placed) {
                S6IconCluster c{};
                c.count      = 1;
                c.entries[0] = it;
                c.bx = it.x; c.by = it.y; c.bw = it.w; c.bh = it.h;
                scratch.clusters.push_back(c);
                scratch.boxes.push_back({ ix0, iy0, ix1, iy1, 1 });
            }
        }

        const size_t nc = scratch.clusters.size();
        if (nc > 1u) {
            bool merged = true;
            while (merged) {
                merged = false;
                for (size_t i = nc; i > 1u; --i) {
                    const size_t ii = i - 1u;
                    auto& bi = scratch.boxes[ii];
                    if (bi.count == 0) continue;
                    auto& ci = scratch.clusters[ii];

                    for (size_t j = 0; j < ii; ++j) {
                        auto& bj = scratch.boxes[j];
                        if (bj.count + bi.count > 32) continue;
                        if (!(bj.x0 > bi.x1 || bi.x0 > bj.x1 ||
                              bj.y0 > bi.y1 || bi.y0 > bj.y1)) {
                            auto& cj = scratch.clusters[j];
                            for (int32_t e = 0; e < ci.count && cj.count < 32; ++e) {
                                cj.entries[cj.count++] = ci.entries[e];
                            }
                            s6_recompute_cluster_bounds(cj, bj);
                            ci.count = 0;
                            ci.bx = ci.by = ci.bw = ci.bh = 0.0f;
                            bi = { 0.0f, 0.0f, 0.0f, 0.0f, 0 };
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
                if (cb.apply_cluster) {
                    cb.apply_cluster(&c);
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

void s6_collect_render_objects_core(
    uint8_t*                     gui_gfx,
    const float*                 parent_mat,
    uint8_t*                     first_node,
    const int32_t*               clip_rect,
    void*                        out_render,
    void*                        out_hover,
    void*                        out_extra,
    const S6GuiCollectCallbacks& cb,
    S6GuiCollectMetrics*         metrics,
    S6SiblingMirrorTable*        mirrors)
{
    if (!first_node || !gui_gfx || !parent_mat) return;
    S6GuiCollectCtx ctx{};
    s6_init_collect_ctx(ctx, gui_gfx, out_render, out_hover, out_extra, cb, metrics, mirrors);
    s6_collect_render_list(ctx, parent_mat[12], parent_mat[13], first_node, clip_rect);
}

void* s6_gui_update_elements_core(
    uint8_t* const* elems,
    int32_t         count,
    void*           mouse,
    uintptr_t       fn_noop_v38,
    uintptr_t       fn_false_vd0,
    uint64_t*       out_scanned,
    uint64_t*       out_devirt_v38,
    uint64_t*       out_devirt_vd0)
{
    if (!elems || count <= 0) return nullptr;

    void*    focus_cand = nullptr;
    uint64_t dev38 = 0;
    uint64_t devd0 = 0;

    for (int32_t i = 0; i < count; ++i) {
        if (i + 12 < count) {
            _mm_prefetch(reinterpret_cast<const char*>(elems[i + 12]), _MM_HINT_T0);
        }
        uint8_t* const el = elems[i];
        if (el[8] != 0u || el[9] == 0u) {
            continue;
        }

        auto* const vt = *reinterpret_cast<uintptr_t**>(el);

        const uintptr_t f38 = vt[0x38 / 8];
        if (f38 == fn_noop_v38 && fn_noop_v38 != 0u) {
            ++dev38;
        } else {
            using UpdateFn = void(__fastcall*)(void*, void*);
            reinterpret_cast<UpdateFn>(f38)(el, mouse);
        }

        el[0x11] = el[0x10];
        el[0x10] = 0u;

        const uintptr_t fd0 = vt[0xd0 / 8];
        if (fd0 == fn_false_vd0 && fn_false_vd0 != 0u) {
            ++devd0;
        } else {
            using CanFocusFn = uint8_t(__fastcall*)(void*);
            if (reinterpret_cast<CanFocusFn>(fd0)(el) != 0u) {
                const uint8_t want_focus = el[0x0b];
                el[0x0b] = 0u;
                if (want_focus != 0u) {
                    focus_cand = el;
                }
            }
        }
    }

    if (out_scanned)    *out_scanned    += static_cast<uint64_t>(count);
    if (out_devirt_v38) *out_devirt_v38 += dev38;
    if (out_devirt_vd0) *out_devirt_vd0 += devd0;
    return focus_cand;
}

void* s6_gui_update_elements_filtered_core(
    uint8_t* const*             elems,
    int32_t                     total_count,
    const std::vector<int32_t>* active_buckets,
    uint32_t                    num_buckets,
    void*                       mouse,
    uintptr_t                   fn_noop_v38,
    uintptr_t                   fn_false_vd0,
    uint64_t*                   out_scanned,
    uint64_t*                   out_devirt_v38,
    uint64_t*                   out_devirt_vd0)
{
    if (!elems || total_count <= 0 || !active_buckets || num_buckets == 0u) return nullptr;

    void*    focus_cand = nullptr;
    uint64_t dev38 = 0;
    uint64_t devd0 = 0;

    for (uint32_t b = 0u; b < num_buckets; ++b) {
        const auto& bucket = active_buckets[b];
        const size_t bn = bucket.size();
        for (size_t k = 0u; k < bn; ++k) {
            uint8_t* const el = elems[bucket[k]];
            if (el[8] != 0u || el[9] == 0u) {
                continue;
            }

            auto* const vt = *reinterpret_cast<uintptr_t**>(el);

            const uintptr_t f38 = vt[0x38 / 8];
            if (f38 == fn_noop_v38 && fn_noop_v38 != 0u) {
                ++dev38;
            } else {
                using UpdateFn = void(__fastcall*)(void*, void*);
                reinterpret_cast<UpdateFn>(f38)(el, mouse);
            }

            el[0x11] = el[0x10];
            el[0x10] = 0u;

            const uintptr_t fd0 = vt[0xd0 / 8];
            if (fd0 == fn_false_vd0 && fn_false_vd0 != 0u) {
                ++devd0;
            } else {
                using CanFocusFn = uint8_t(__fastcall*)(void*);
                if (reinterpret_cast<CanFocusFn>(fd0)(el) != 0u) {
                    const uint8_t want_focus = el[0x0b];
                    el[0x0b] = 0u;
                    if (want_focus != 0u) {
                        focus_cand = el;
                    }
                }
            }
        }
    }

    if (out_scanned)    *out_scanned    += static_cast<uint64_t>(total_count);
    if (out_devirt_v38) *out_devirt_v38 += dev38;
    if (out_devirt_vd0) *out_devirt_vd0 += devd0;
    return focus_cand;
}

int32_t s6_compact_ptrs_by_vtable(void** data, int32_t count, uintptr_t drop_vtable) {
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

int32_t s6_compact_ptrs_by_sorted_set(
    void**             data,
    int32_t            count,
    const void* const* sorted_drops,
    size_t             num_drops)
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

S6PaceDecision s6_eval_pace_state(const S6PaceInput& in, S6PaceState& st) {
    S6PaceDecision out{};

    if (!in.window_active) {
        st.was_minimized = true;
        out.is_minimized = true;
        return out;
    }

    if (st.was_minimized) {
        st.was_minimized         = false;
        st.input_grace_until_qpc = in.now_qpc + st.grace_qpc;
        out.force_immediate      = true;
        return out;
    }

    if (!in.has_idler || in.exiting) {
        return out;
    }

    const bool sys_changed = (!st.cam_initialized) || (in.viewed_system_id != st.last_viewed_sys);
    const bool cam_changed =
        (!st.cam_initialized) ||
        s6_float_arr_changed(in.cam_vp,  st.last_vp,  16, 1e-3f) ||
        s6_float_arr_changed(in.cam_pos, st.last_pos,  3, 1e-2f);

    if (sys_changed || cam_changed) {
        st.cam_initialized = true;
        st.last_viewed_sys = in.viewed_system_id;
        std::memcpy(st.last_vp,  in.cam_vp,  sizeof(st.last_vp));
        std::memcpy(st.last_pos, in.cam_pos, sizeof(st.last_pos));
        st.input_grace_until_qpc = in.now_qpc + st.grace_qpc;
        out.force_immediate      = true;
        return out;
    }

    if (in.user_input_active) {
        st.input_grace_until_qpc = in.now_qpc + st.grace_qpc;
        out.force_immediate      = true;
        return out;
    }

    if (in.now_qpc < st.input_grace_until_qpc) {
        return out;
    }

    if (in.viewed_system_id == -1 && in.game_paused == 0u && in.game_speed >= 3) {
        out.should_pace_ff = true;
    }
    return out;
}

bool s6_should_skip_outer_render(
    const S6PaceDecision& dec,
    int64_t               now_qpc,
    int64_t               last_rendered_qpc,
    int32_t               fast_hz,
    int64_t               pace_interval_qpc,
    int64_t               min_drain_interval_qpc,
    int64_t               ff_drain_interval_qpc,
    bool*                 out_is_min_skip) noexcept
{
    if (out_is_min_skip) *out_is_min_skip = false;

    if (dec.is_minimized) {
        if (last_rendered_qpc != 0 &&
            min_drain_interval_qpc > 0 &&
            (now_qpc - last_rendered_qpc) < min_drain_interval_qpc) {
            if (out_is_min_skip) *out_is_min_skip = true;
            return true;
        }
        return false;
    }

    if (fast_hz >= 0 && dec.should_pace_ff) {
        const int64_t eff_interval =
            (fast_hz == 0) ? ff_drain_interval_qpc : pace_interval_qpc;
        if (last_rendered_qpc != 0 &&
            eff_interval > 0 &&
            (now_qpc - last_rendered_qpc) < eff_interval) {
            return true;
        }
    }

    return false;
}

void s6_resolve_smooth_config(int32_t* out_budget_ms, int32_t* out_hold_ms) noexcept {
    int32_t budget_ms = mts_env_int(L"MTS_RENDER_SMOOTH_TICK_MS", -1);
    if (budget_ms < 0) {
        budget_ms = mts_env_int(L"MTS_SMOOTH_INTERACT_TICK_MS", kS6DefaultSmoothBudgetMs);
    }
    if (budget_ms < 1)  budget_ms = 1;
    if (budget_ms > 16) budget_ms = 16;

    int32_t hold_ms = mts_env_int(L"MTS_RENDER_SMOOTH_MS", -1);
    if (hold_ms < 0) {
        hold_ms = mts_env_int(L"MTS_SMOOTH_INTERACT_MS", kS6DefaultSmoothHoldMs);
    }
    if (hold_ms < 0)    hold_ms = 0;
    if (hold_ms > 2000) hold_ms = 2000;

    if (out_budget_ms) *out_budget_ms = budget_ms;
    if (out_hold_ms)   *out_hold_ms   = hold_ms;
}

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
    bool*        out_lock_suppressed) noexcept
{
    if (out_is_sys_switch)         *out_is_sys_switch = false;
    if (out_perceptible_cam_moved) *out_perceptible_cam_moved = false;
    if (out_lock_suppressed)       *out_lock_suppressed = false;
    if (!cam_vp || !cam_pos || !io_initialized || !io_last_viewed_sys ||
        !io_last_vp || !io_last_pos || !io_last_sample_qpc) {
        return false;
    }

    if (!*io_initialized) {
        *io_initialized     = true;
        *io_last_viewed_sys = viewed_system_id;
        std::memcpy(io_last_vp,  cam_vp,  16u * sizeof(float));
        std::memcpy(io_last_pos, cam_pos, 3u * sizeof(float));
        *io_last_sample_qpc = now_qpc;
        return false;
    }

    if (viewed_system_id != *io_last_viewed_sys) {
        *io_last_viewed_sys = viewed_system_id;
        std::memcpy(io_last_vp,  cam_vp,  16u * sizeof(float));
        std::memcpy(io_last_pos, cam_pos, 3u * sizeof(float));
        *io_last_sample_qpc = now_qpc;
        if (out_is_sys_switch) *out_is_sys_switch = true;
        return true;
    }

    constexpr float kSmoothVpRotEps   = 5e-3f;
    constexpr float kSmoothVpTransEps = 0.25f;
    constexpr float kSmoothPosEps     = 0.25f;

    const bool rot_diff   = s6_float_arr_changed(cam_vp,      io_last_vp,      12u, kSmoothVpRotEps);
    const bool trans_diff = s6_float_arr_changed(cam_vp + 12, io_last_vp + 12, 4u,  kSmoothVpTransEps);
    const bool pos_diff   = s6_float_arr_changed(cam_pos,     io_last_pos,     3u,  kSmoothPosEps);
    const bool moved      = rot_diff || trans_diff || pos_diff;

    if (moved) {
        std::memcpy(io_last_vp,  cam_vp,  16u * sizeof(float));
        std::memcpy(io_last_pos, cam_pos, 3u * sizeof(float));
        *io_last_sample_qpc = now_qpc;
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

    if (sample_period_qpc <= 0 || now_qpc < *io_last_sample_qpc ||
        (now_qpc - *io_last_sample_qpc) >= sample_period_qpc) {
        std::memcpy(io_last_vp,  cam_vp,  16u * sizeof(float));
        std::memcpy(io_last_pos, cam_pos, 3u * sizeof(float));
        *io_last_sample_qpc = now_qpc;
    }
    return false;
}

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
    int64_t   last_day_tick_qpc) noexcept
{
    if (!is_single_player || !window_active ||
        game_paused != 0u || game_speed < 3 || in_midtick != 0u) {
        if (io_window_active)   *io_window_active   = false;
        if (io_sim_used_qpc)    *io_sim_used_qpc    = 0;
        if (io_ticks_in_window) *io_ticks_in_window = 0u;
        return false;
    }
    if (now_qpc >= smooth_until_qpc) {
        if (io_window_active)    *io_window_active    = false;
        if (io_window_start_qpc) *io_window_start_qpc = 0;
        if (io_sim_used_qpc)     *io_sim_used_qpc     = 0;
        if (io_ticks_in_window)  *io_ticks_in_window  = 0u;
        return false;
    }
    if (sim_budget_qpc <= 0 || frame_period_qpc <= 0 ||
        !io_window_active || !io_window_start_qpc || !io_sim_used_qpc || !io_ticks_in_window) {
        return false;
    }

    if (!*io_window_active || now_qpc < *io_window_start_qpc ||
        (now_qpc - *io_window_start_qpc) >= frame_period_qpc) {
        *io_window_active    = true;
        *io_window_start_qpc = now_qpc;
        *io_sim_used_qpc     = 0;
        *io_ticks_in_window  = 0u;
        return false; // Always allow >= 1 tick per frame window!
    }

    if (*io_ticks_in_window == 0u) {
        return false;
    }
    if (rendered_since_tick == 0u) {
        return true;
    }
    if (*io_sim_used_qpc >= sim_budget_qpc) {
        return true;
    }
    if (upcoming_is_day_tick) {
        if (*io_sim_used_qpc > 0 && last_day_tick_qpc > 0 &&
            (*io_sim_used_qpc + last_day_tick_qpc) > sim_budget_qpc) {
            return true;
        }
    } else if (est_subtick_qpc > 0 && (*io_sim_used_qpc + est_subtick_qpc) > sim_budget_qpc) {
        return true;
    }
    return false;
}

void s6_smooth_budget_record_tick(
    int64_t   tick_start_qpc,
    int64_t   tick_dur_qpc,
    bool      was_day_tick,
    bool*     io_window_active,
    int64_t*  io_window_start_qpc,
    int64_t*  io_sim_used_qpc,
    uint32_t* io_ticks_in_window,
    int64_t*  io_est_subtick_qpc,
    int64_t*  io_last_day_tick_qpc) noexcept
{
    const int64_t dur = (tick_dur_qpc > 0) ? tick_dur_qpc : 0;
    if (io_window_active && io_window_start_qpc && io_sim_used_qpc && io_ticks_in_window) {
        if (!*io_window_active) {
            *io_window_active    = true;
            *io_window_start_qpc = tick_start_qpc;
            *io_sim_used_qpc     = 0;
            *io_ticks_in_window  = 0u;
        }
        *io_sim_used_qpc += dur;
        ++(*io_ticks_in_window);
    }
    if (was_day_tick) {
        if (io_last_day_tick_qpc) *io_last_day_tick_qpc = dur;
    } else if (io_est_subtick_qpc) {
        if (*io_est_subtick_qpc <= 0) {
            *io_est_subtick_qpc = dur;
        } else if (dur < *io_est_subtick_qpc) {
            *io_est_subtick_qpc = (*io_est_subtick_qpc + dur * 3LL) / 4LL;
        } else {
            *io_est_subtick_qpc = (*io_est_subtick_qpc + dur) / 2LL;
        }
    }
}

bool s6_should_defer_tick_for_smooth_interact(const S6SmoothTickInput& in) noexcept {
    if (!in.is_single_player || !in.window_active) return false;
    if (in.game_paused != 0u || in.game_speed < 3 || in.in_midtick != 0u) return false;
    if (in.now_qpc >= in.smooth_until_qpc) return false;
    if (in.rendered_since_tick == 0u) return true;
    if (in.min_tick_interval > 0 && (in.now_qpc - in.last_tick_qpc) < in.min_tick_interval) {
        return true;
    }
    return false;
}

uint32_t s6_cached_dblclick_eval(
    uint64_t            now_ms,
    uint64_t            ttl_ms,
    S6DoubleClickCache& cache,
    uint32_t (*query_fn)())
{
    if (!cache.initialized || (now_ms - cache.last_refresh_ms) >= ttl_ms) {
        cache.cached_ms       = query_fn ? query_fn() : 500u;
        cache.last_refresh_ms = now_ms;
        cache.initialized     = true;
    }
    return cache.cached_ms;
}

// ============================================================================
// Module Lifecycle (init / shutdown / JSON)
// ============================================================================

OptModuleResult init_opt_s6_render(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s6_render";

    const bool master     = mts_env_bool(L"MTS_OPT_S6_RENDER", false);
    const int32_t fast_hz = mts_env_int(L"MTS_RENDER_FAST_HZ", -1);
    if (!master && fast_hz < 0) {
        res.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (set MTS_OPT_S6_RENDER=1)");
        return res;
    }

    g_s6.exe_base   = ctx.exe_base;
    g_s6.exe_module = ctx.exe_module ? ctx.exe_module : reinterpret_cast<HMODULE>(ctx.exe_base);
    g_s6.log_fn     = ctx.log_fn;
    g_s6.enabled    = true;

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
    if (g_s6.grace_ms < 0)    g_s6.grace_ms = 0;
    if (g_s6.grace_ms > 2000) g_s6.grace_ms = 2000;
    s6_resolve_smooth_config(&g_s6.smooth_tick_ms, &g_s6.smooth_ms);

    uint32_t default_thr = (ctx.physical_cores >= 8u) ? 8u : ((ctx.physical_cores >= 4u) ? 4u : 2u);
    default_thr = mts_cap_helper_pool_threads(default_thr);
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
    g_s6.pace_state.grace_qpc         = (g_s6.qpc_freq * g_s6.grace_ms) / 1000LL;
    g_s6.smooth_window_qpc            = (g_s6.qpc_freq * g_s6.smooth_ms) / 1000LL;
    g_s6.smooth_sys_window_qpc        = (g_s6.qpc_freq * (g_s6.smooth_ms + 100)) / 1000LL;
    g_s6.smooth_tick_interval         = (g_s6.qpc_freq * g_s6.smooth_tick_ms) / 1000LL;
    g_s6.smooth_tick_budget_qpc       = g_s6.smooth_tick_interval;
    g_s6.smooth_frame_period_qpc      = (g_s6.qpc_freq * 16000LL) / 1000000LL;
    g_s6.smooth_cam_sample_period_qpc = (g_s6.qpc_freq * 14000LL) / 1000000LL;
    g_s6.cam_input_grace_qpc          = (g_s6.qpc_freq * 250LL) / 1000LL;
    if (g_s6.fast_hz > 0) {
        g_s6.pace_interval_qpc = g_s6.qpc_freq / g_s6.fast_hz;
        g_s6.icon_interval_qpc = g_s6.pace_interval_qpc;
    } else {
        g_s6.pace_interval_qpc = 0;
        g_s6.icon_interval_qpc = 0;
    }

    // Bind verified engine helper addresses
    g_s6.fn_carray_push_back = reinterpret_cast<CArrayPushBackFn>(ctx.exe_base + render_rva::kCArrayPushBack);
    g_s6.fn_carray_insert_at = reinterpret_cast<CArrayInsertAtFn>(ctx.exe_base + render_rva::kCArrayInsertAt);
    g_s6.fn_is_pos_on_screen = reinterpret_cast<IsPosOnScreenGridFn>(ctx.exe_base + render_rva::kIsPosOnScreenGrid);
    g_s6.fn_gal_icon_pfor    = reinterpret_cast<GalIconParallelForFn>(ctx.exe_base + render_rva::kGalIconParallelFor);
    g_s6.fn_wg_wait          = reinterpret_cast<WaitGroupWaitFn>(ctx.exe_base + render_rva::kWaitGroupWait);
    g_s6.fn_wg_vec_dtor      = reinterpret_cast<WaitGroupVecDtorFn>(ctx.exe_base + render_rva::kWaitGroupVecDtor);
    g_s6.fn_crt_free_sz      = reinterpret_cast<CrtFreeSizedFn>(ctx.exe_base + render_rva::kCrtFreeSized);

    g_s6.gui_cb.fn_is_visible      = ctx.exe_base + render_rva::kGuiObjIsVisible;
    g_s6.gui_cb.fn_children_vis    = ctx.exe_base + render_rva::kGuiObjChildrenVis;
    g_s6.gui_cb.fn_ret_true        = ctx.exe_base + render_rva::kGuiRetTrue;
    g_s6.gui_cb.fn_ret_false       = ctx.exe_base + render_rva::kGuiRetFalse;
    g_s6.gui_cb.fn_ret_zero32      = ctx.exe_base + render_rva::kGuiRetZero32;
    g_s6.gui_cb.fn_should_render_p = ctx.exe_base + render_rva::kGuiShouldRenderPtr;
    g_s6.gui_cb.visible_counter    = reinterpret_cast<uint32_t*>(ctx.exe_base + render_rva::kGuiVisibleCounter);
    g_s6.gui_cb.hit_const_a        = reinterpret_cast<const void*>(ctx.exe_base + render_rva::kGuiHitConstA);
    g_s6.gui_cb.hit_const_b        = reinterpret_cast<const void*>(ctx.exe_base + render_rva::kGuiHitConstB);
    g_s6.gui_cb.push_back_slow     = reinterpret_cast<void(__fastcall*)(void*, void**)>(
                                         ctx.exe_base + render_rva::kCArrayPushBack);

    g_s6.cull_cb.fn_should_cull_fast = ctx.exe_base + render_rva::kMapIconShouldCull;
    g_s6.cull_cb.fn_gal_group_fast   = ctx.exe_base + render_rva::kGalObjGetCullGroup;
    g_s6.cull_cb.apply_cluster       = reinterpret_cast<void(__fastcall*)(S6IconCluster*)>(
                                           ctx.exe_base + render_rva::kCullIconsApply);

    uint32_t ok   = 0;
    uint32_t fail = 0;
    const HookTxMark tx = mts_hook_tx_begin();

    // S6R1: CGuiGraphics::CollectRenderObjects
    if (g_s6.enable_gui_collect) {
        if (mts_install_detour(
                "S6R1_CollectRenderObjects",
                ctx.exe_base + render_rva::kCollectRenderObjects,
                reinterpret_cast<void*>(&detour_collect_render_objects),
                reinterpret_cast<void**>(&g_s6.orig_collect_render),
                render_rva::kSigCollectRenderObjects,
                sizeof(render_rva::kSigCollectRenderObjects))) {
            ++ok;
        } else {
            g_s6.enable_gui_collect = false;
            g_s6.enable_gui_tree    = false;
            ++fail;
        }
    }

    // S6R1v4: 5 O(1) CGuiObject tree mutator hooks
    if (g_s6.enable_gui_tree) {
        uint32_t tree_ok = 0u;
        if (mts_install_detour(
                "S6R1t1_GuiObjDtor",
                ctx.exe_base + render_rva::kGuiObjDtor,
                reinterpret_cast<void*>(&detour_gui_obj_dtor),
                reinterpret_cast<void**>(&g_s6.orig_gui_dtor),
                render_rva::kSigGuiObjDtor,
                sizeof(render_rva::kSigGuiObjDtor))) { ++tree_ok; ++ok; } else { ++fail; }

        if (mts_install_detour(
                "S6R1t2_GuiObjUnlink",
                ctx.exe_base + render_rva::kGuiObjUnlink,
                reinterpret_cast<void*>(&detour_gui_obj_unlink),
                reinterpret_cast<void**>(&g_s6.orig_gui_unlink),
                render_rva::kSigGuiObjUnlink,
                sizeof(render_rva::kSigGuiObjUnlink))) { ++tree_ok; ++ok; } else { ++fail; }

        if (mts_install_detour(
                "S6R1t3_GuiObjAttachBack",
                ctx.exe_base + render_rva::kGuiObjAttachBack,
                reinterpret_cast<void*>(&detour_gui_obj_attach_back),
                reinterpret_cast<void**>(&g_s6.orig_gui_attach_back),
                render_rva::kSigGuiObjAttachBack,
                sizeof(render_rva::kSigGuiObjAttachBack))) { ++tree_ok; ++ok; } else { ++fail; }

        if (mts_install_detour(
                "S6R1t4_GuiObjAttachFront",
                ctx.exe_base + render_rva::kGuiObjAttachFront,
                reinterpret_cast<void*>(&detour_gui_obj_attach_front),
                reinterpret_cast<void**>(&g_s6.orig_gui_attach_frt),
                render_rva::kSigGuiObjAttachFront,
                sizeof(render_rva::kSigGuiObjAttachFront))) { ++tree_ok; ++ok; } else { ++fail; }

        if (mts_install_detour(
                "S6R1t5_GuiObjInsertAfter",
                ctx.exe_base + render_rva::kGuiObjInsertAfter,
                reinterpret_cast<void*>(&detour_gui_obj_insert_after),
                reinterpret_cast<void**>(&g_s6.orig_gui_ins_after),
                render_rva::kSigGuiObjInsertAfter,
                sizeof(render_rva::kSigGuiObjInsertAfter))) { ++tree_ok; ++ok; } else { ++fail; }

        if (tree_ok != 5u) {
            g_s6.enable_gui_tree = false;
        }
    }

    // S6R2a: CMapIconManager::CullIcons
    if (g_s6.enable_cull_icons) {
        if (mts_install_detour(
                "S6R2a_MapIconCullIcons",
                ctx.exe_base + render_rva::kMapIconCullIcons,
                reinterpret_cast<void*>(&detour_cull_icons),
                reinterpret_cast<void**>(&g_s6.orig_cull_icons),
                render_rva::kSigMapIconCullIcons,
                sizeof(render_rva::kSigMapIconCullIcons))) {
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
                ctx.exe_base + render_rva::kMapIconMgrUpdate,
                reinterpret_cast<void*>(&detour_map_icon_mgr_update),
                reinterpret_cast<void**>(&g_s6.orig_map_icon_update),
                render_rva::kSigMapIconMgrUpdate,
                sizeof(render_rva::kSigMapIconMgrUpdate))) {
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
                ctx.exe_base + render_rva::kUpdateGalObjIcons,
                reinterpret_cast<void*>(&detour_update_gal_obj_icons),
                reinterpret_cast<void**>(&g_s6.orig_update_gal_ic),
                render_rva::kSigUpdateGalObjIcons,
                sizeof(render_rva::kSigUpdateGalObjIcons))) {
            ++ok;
        } else {
            ++fail;
        }

        if (mts_install_detour(
                "S6R6b_UpdateGalIconArray",
                ctx.exe_base + render_rva::kUpdateGalIconArray,
                reinterpret_cast<void*>(&detour_update_gal_icon_array),
                reinterpret_cast<void**>(&g_s6.orig_update_gal_arr),
                render_rva::kSigUpdateGalIconArray,
                sizeof(render_rva::kSigUpdateGalIconArray))) {
            ++ok;
        } else {
            ++fail;
        }
    }

    // S6R3a + S6R3b: CGui::HandleInput + mid-function parallel widget filter
    if (g_s6.enable_input_fast) {
        if (mts_install_detour(
                "S6R3a_GuiHandleInput",
                ctx.exe_base + render_rva::kGuiHandleInput,
                reinterpret_cast<void*>(&detour_gui_handle_input),
                reinterpret_cast<void**>(&g_s6.orig_gui_handle_in),
                render_rva::kSigGuiHandleInput,
                sizeof(render_rva::kSigGuiHandleInput))) {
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

    // S6R4: Cached GetDoubleClickTime IAT hook via iat_patch()
    if (g_s6.enable_dblclick_cache) {
        if (s6_install_dblclick_iat_hook(ctx)) {
            ++ok;
        } else {
            g_s6.enable_dblclick_cache = false;
            ++fail;
        }
    }

    // S6R5a + S6R5b + S6R5c zero-hook pre-gate
    if (g_s6.enable_render_pace) {
        if (mts_install_detour(
                "S6R5a_AppUpdateOneFrame",
                ctx.exe_base + render_rva::kAppUpdateOneFrame,
                reinterpret_cast<void*>(&detour_app_update_one_frame),
                reinterpret_cast<void**>(&g_s6.orig_update_frame),
                render_rva::kSigAppUpdateOneFrame,
                sizeof(render_rva::kSigAppUpdateOneFrame))) {
            ++ok;
        } else {
            ++fail;
        }

        if (mts_install_detour(
                "S6R5b_InGameIdlerRender",
                ctx.exe_base + render_rva::kInGameIdlerRender,
                reinterpret_cast<void*>(&detour_ingame_idler_render),
                reinterpret_cast<void**>(&g_s6.orig_ingame_render),
                render_rva::kSigInGameIdlerRender,
                sizeof(render_rva::kSigInGameIdlerRender))) {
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
                ctx.exe_base + render_rva::kUpdateTickSpeed,
                reinterpret_cast<void*>(&detour_update_tick_speed),
                reinterpret_cast<void**>(&g_s6.orig_update_tick_spd),
                render_rva::kSigUpdateTickSpeed,
                sizeof(render_rva::kSigUpdateTickSpeed))) {
            ++ok;
        } else {
            g_s6.enable_smooth_interact = false;
            ++fail;
        }
    }

    if (fail > 0u) {
        mts_set_midtick_pregate(nullptr);
        s6_restore_dblclick_iat_hook();
        mts_hook_tx_rollback(tx);
        g_s6.gui_loop_patched       = false;
        g_s6.enable_gui_collect     = false;
        g_s6.enable_gui_tree        = false;
        g_s6.enable_cull_icons      = false;
        g_s6.enable_map_icon_mgr    = false;
        g_s6.enable_gal_icons       = false;
        g_s6.enable_input_fast      = false;
        g_s6.enable_dblclick_cache  = false;
        g_s6.enable_render_pace     = false;
        g_s6.enable_smooth_interact = false;
        ok                          = 0u;
    }

    g_s6.hooks_ok     = ok;
    g_s6.hooks_failed = fail;

    res.enabled      = true;
    res.installed    = (ok > 0u && fail == 0u);
    res.hooks_ok     = ok;
    res.hooks_failed = fail;
    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "v314 gui=%d(tree=%d) cull=%d icons=%d gal=%d input=%d dblclk=%d pace=%d smooth=%d(%dms/%dms) thr=%u fast_hz=%d grace=%dms",
        g_s6.enable_gui_collect ? 1 : 0,
        g_s6.enable_gui_tree ? 1 : 0,
        g_s6.enable_cull_icons ? 1 : 0,
        g_s6.enable_map_icon_mgr ? 1 : 0,
        g_s6.enable_gal_icons ? 1 : 0,
        g_s6.enable_input_fast ? 1 : 0,
        g_s6.enable_dblclick_cache ? 1 : 0,
        g_s6.enable_render_pace ? 1 : 0,
        g_s6.enable_smooth_interact ? 1 : 0,
        g_s6.smooth_tick_ms,
        g_s6.smooth_ms,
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
        "\"smooth_tick_ms\": %d, "
        "\"smooth_ms\": %d, "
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
        "\"smooth_lock_suppressed\": %llu, "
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
        g_s6.smooth_tick_ms,
        g_s6.smooth_ms,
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
        static_cast<unsigned long long>(g_s6.smooth_lock_suppressed),
        g_s6.main_hwnd ? 1 : 0,
        static_cast<unsigned long long>(g_s6.cam_change_events),
        static_cast<unsigned long long>(g_s6.input_active_events),
        g_s6.diag_last_viewed_sys,
        g_s6.diag_last_speed,
        static_cast<unsigned>(g_s6.diag_last_paused));
}

} // namespace mts::v314
