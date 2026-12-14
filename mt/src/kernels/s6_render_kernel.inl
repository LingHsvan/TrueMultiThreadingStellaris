// Pure C++20 core algorithms for opt_s6_render (shared by Windows opt_s6_render.cpp
// and portable macOS/CTest kernel_s6_render.cpp).

inline void s6_prefetch_t0(const void* p) noexcept {
#if defined(_MSC_VER) || defined(__x86_64__) || defined(_M_X64)
    _mm_prefetch(static_cast<const char*>(p), _MM_HINT_T0);
#elif defined(__GNUC__) || defined(__clang__)
    __builtin_prefetch(p, 0, 3);
#else
    (void)p;
#endif
}

inline bool s6_float_arr_changed(const float* a, const float* b, size_t n, float eps) noexcept {
    for (size_t i = 0; i < n; ++i) {
        if (std::fabs(a[i] - b[i]) > eps) {
            return true;
        }
    }
    return false;
}

inline void s6_recount_active_mirrors(S6SiblingMirrorTable& tbl) noexcept {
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

inline size_t s6_promote_mirror_slot(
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

inline void s6_recompute_cluster_bounds(S6IconCluster& c, S6HotClusterBox& b) {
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

inline void s6_carray_push_fast(
    void* arr_ptr,
    void* elem,
    void (MTS_FASTCALL* push_back_slow)(void*, void**))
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

inline void s6_init_collect_ctx(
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
    ctx.mouse_pos_packed = *reinterpret_cast<const uint64_t*>(gui_gfx + 0x350u);

    if (out_hover != nullptr) {
        const int32_t mx_i = static_cast<int32_t>(*reinterpret_cast<const float*>(gui_gfx + 0x350u));
        const float   mx_f =
            (static_cast<float>(mx_i) * (*reinterpret_cast<const float*>(gui_gfx + 0x84u)) /
             static_cast<float>(*reinterpret_cast<const int32_t*>(gui_gfx + 0x28u))) *
                static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const uint32_t*>(gui_gfx + 0x2f4u))) +
            static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const uint32_t*>(gui_gfx + 0x300u)));
        ctx.mouse_sx = static_cast<int32_t>(mx_f);

        const int32_t my_i = static_cast<int32_t>(*reinterpret_cast<const float*>(gui_gfx + 0x354u));
        const float   my_f =
            (static_cast<float>(my_i) * (*reinterpret_cast<const float*>(gui_gfx + 0x88u)) /
             static_cast<float>(*reinterpret_cast<const int32_t*>(gui_gfx + 0x2cu))) *
                static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const uint32_t*>(gui_gfx + 0x2f0u))) +
            static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const uint32_t*>(gui_gfx + 0x304u)));
        ctx.mouse_sy = static_cast<int32_t>(my_f);
    }
}

inline void s6_emit_visible_gui_node(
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
        if (node[0xb8] == 1u) {
            const auto* nr = reinterpret_cast<const int32_t*>(node + 0xa8u);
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
        node[0xbb] = 1u;
        std::memcpy(node + 0xa8u, r, 16);
    }

    bool should_render = false;
    const uintptr_t f_sr = vt[0x60 / 8];
    if (f_sr == cb.fn_ret_true && cb.fn_ret_true != 0u) {
        should_render = true;
    } else if (f_sr == cb.fn_ret_false && cb.fn_ret_false != 0u) {
        should_render = false;
    } else if (f_sr == cb.fn_should_render_p && cb.fn_should_render_p != 0u) {
        should_render = (*reinterpret_cast<const uint64_t*>(node + 0x178u) != 0u);
    } else {
        using BoolFn = uint8_t(MTS_FASTCALL*)(void*);
        should_render = (reinterpret_cast<BoolFn>(f_sr)(node) != 0u);
    }

    if (should_render) {
        const uintptr_t f_v48 = vt[0x48 / 8];
        if (f_v48 != cb.fn_ret_zero32 || cb.fn_ret_zero32 == 0u) {
            using PreFn = uint32_t(MTS_FASTCALL*)(void*);
            (void)reinterpret_cast<PreFn>(f_v48)(node);
        }
        s6_carray_push_fast(ctx.out_render, node, cb.push_back_slow);
        if (ctx.metrics) {
            ++ctx.metrics->nodes_emitted;
        }
    }

    if (ctx.out_extra != nullptr &&
        *reinterpret_cast<const uint64_t*>(node + 0x98u) != 0u) {
        s6_carray_push_fast(ctx.out_extra, node, cb.push_back_slow);
    }

    if (ctx.out_hover != nullptr &&
        *reinterpret_cast<const uint64_t*>(node + 0x98u) != 0u) {
        uint8_t clipped_out = 0u;
        if (node[0xbb] != 0u) {
            const auto* nr = reinterpret_cast<const int32_t*>(node + 0xa8u);
            if (ctx.mouse_sx < nr[0] || ctx.mouse_sx >= nr[2] ||
                ctx.mouse_sy < nr[1] || ctx.mouse_sy >  nr[3]) {
                clipped_out = 1u;
            }
        }
        if (node[0x56] != 0u) {
            s6_carray_push_fast(ctx.out_hover, node, cb.push_back_slow);
        } else if (clipped_out == 0u) {
            uint32_t local_vec3[3] = { 0u, 0u, 0u };
            if (cb.hit_const_b != nullptr) {
                std::memcpy(local_vec3, cb.hit_const_b, 12);
            }
            using HitTestFn = float(MTS_FASTCALL*)(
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
            s6_prefetch_t0(p);
            s6_prefetch_t0(p + 0x80u);
            s6_prefetch_t0(p + 0x100u);
        }

        const uint8_t* const node = nodes[i].node;
        const auto* const vt      = *reinterpret_cast<const uintptr_t* const*>(node);

        uint8_t mask = 0u;
        const uintptr_t f_v = vt[0x78 / 8];
        if (f_v == fn_vis && fn_vis != 0u) {
            if (node[0xb9] != 0u) mask |= 0x01u;
        } else {
            mask |= 0x04u;
        }

        if (*reinterpret_cast<const uint8_t* const*>(node + 0x80u) != nullptr) {
            const uintptr_t f_c = vt[0x2b8 / 8];
            if (f_c == fn_cvis && fn_cvis != 0u) {
                if (node[0x108] != 0u) mask |= 0x02u;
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
            s6_prefetch_t0(p);
            s6_prefetch_t0(p + 0x80u);
            s6_prefetch_t0(p + 0x100u);
        }

        const uint8_t* const node = siblings[i];
        const auto* const vt      = *reinterpret_cast<const uintptr_t* const*>(node);

        uint8_t mask = 0u;
        const uintptr_t f_v = vt[0x78 / 8];
        if (f_v == fn_vis && fn_vis != 0u) {
            if (node[0xb9] != 0u) mask |= 0x01u;
        } else {
            mask |= 0x04u;
        }

        if (*reinterpret_cast<const uint8_t* const*>(node + 0x80u) != nullptr) {
            const uintptr_t f_c = vt[0x2b8 / 8];
            if (f_c == fn_cvis && fn_cvis != 0u) {
                if (node[0x108] != 0u) mask |= 0x02u;
            } else if (f_c == fn_true && fn_true != 0u) {
                mask |= 0x02u;
            } else {
                mask |= 0x08u;
            }
        }
        vis_mask[i] = mask;
    }
}

inline void s6_collect_render_list(
    const S6GuiCollectCtx& ctx,
    float                  parent_tx,
    float                  parent_ty,
    uint8_t*               first_node,
    const int32_t*         clip_rect);

inline void s6_recurse_gui_children(
    const S6GuiCollectCtx& ctx,
    uint8_t*               node,
    float                  tx,
    float                  ty,
    const int32_t*         clip_rect)
{
    int32_t child_clip_buf[4];
    const int32_t* child_clip = nullptr;
    const uint8_t clip_mode = node[0xb8];
    if (clip_mode == 2u) {
        child_clip = nullptr;
    } else if (clip_mode == 1u) {
        std::memcpy(child_clip_buf, node + 0xa8u, 16);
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

    uint8_t* const child_head = *reinterpret_cast<uint8_t**>(node + 0x80u);
    if (child_head != nullptr) {
        s6_collect_render_list(ctx, tx, ty, child_head, child_clip);
    }
}

inline void s6_collect_render_list_tail(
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

        uint8_t* const next = *reinterpret_cast<uint8_t**>(node + 0x78u);
        if (next != nullptr) {
            s6_prefetch_t0(next);
            s6_prefetch_t0(next + 0x80u);
            s6_prefetch_t0(next + 0x100u);
        }

        if (ctx.metrics) {
            ++ctx.metrics->nodes_visited;
        }

        auto* const vt = *reinterpret_cast<uintptr_t**>(node);

        uint8_t visible = 0u;
        const uintptr_t f_vis = vt[0x78 / 8];
        if (f_vis == cb.fn_is_visible && cb.fn_is_visible != 0u) {
            visible = node[0xb9];
        } else {
            using VisFn = uint8_t(MTS_FASTCALL*)(void*);
            visible = reinterpret_cast<VisFn>(f_vis)(node);
        }

        uint8_t* const first_child = *reinterpret_cast<uint8_t**>(node + 0x80u);
        bool has_vis_children = false;
        if (first_child != nullptr) {
            const uintptr_t f_cvis = vt[0x2b8 / 8];
            if (f_cvis == cb.fn_children_vis && cb.fn_children_vis != 0u) {
                has_vis_children = (node[0x108] != 0u);
            } else if (f_cvis == cb.fn_ret_true && cb.fn_ret_true != 0u) {
                has_vis_children = true;
            } else {
                using VisFn = uint8_t(MTS_FASTCALL*)(void*);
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

        const float tx = parent_tx + *reinterpret_cast<const float*>(node + 0x60u);
        const float ty = parent_ty + *reinterpret_cast<const float*>(node + 0x64u);
        *reinterpret_cast<float*>(node + 0x68u) = tx;
        *reinterpret_cast<float*>(node + 0x6cu) = ty;

        if (visible != 0u) {
            s6_emit_visible_gui_node(ctx, node, vt, clip_rect, first_breaks_clip);
        }

        if (has_vis_children) {
            s6_recurse_gui_children(ctx, node, tx, ty, clip_rect);
        }

        node = *reinterpret_cast<uint8_t**>(node + 0x78u);
    }

    if (out_count != nullptr) {
        *out_count = count;
    }
}

inline void s6_collect_subtree_flat(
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
    stack[0].first_breaks_clip = (m.sub_nodes[0].node[0xb8] == 2u);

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
            using VisFn = uint8_t(MTS_FASTCALL*)(void*);
            visible = reinterpret_cast<VisFn>(vt[0x78 / 8])(node);
        }

        bool has_vis_children = ((vm & 0x02u) != 0u);
        if ((vm & 0x08u) != 0u) {
            using VisFn = uint8_t(MTS_FASTCALL*)(void*);
            has_vis_children = (reinterpret_cast<VisFn>(vt[0x2b8 / 8])(node) != 0u);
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

        const float tx = cur.tx + *reinterpret_cast<const float*>(node + 0x60u);
        const float ty = cur.ty + *reinterpret_cast<const float*>(node + 0x64u);
        *reinterpret_cast<float*>(node + 0x68u) = tx;
        *reinterpret_cast<float*>(node + 0x6cu) = ty;

        if (visible != 0u) {
            s6_emit_visible_gui_node(ctx, node, vt, cur_clip, cur.first_breaks_clip);
        }

        const uint32_t sub_end = nodes[i].subtree_end;
        if (has_vis_children && (i + 1u) < sub_end && (depth + 1u) < (kS6SubtreeMaxDepth + 4u)) {
            DepthFrame& child_f = stack[depth + 1u];
            child_f.end_idx = sub_end;
            child_f.tx      = tx;
            child_f.ty      = ty;
            const uint8_t clip_mode = node[0xb8];
            if (clip_mode == 2u) {
                child_f.has_clip = false;
            } else if (clip_mode == 1u) {
                child_f.has_clip = true;
                std::memcpy(child_f.clip_buf, node + 0xa8u, 16);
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
            child_f.first_breaks_clip = (nodes[i + 1u].node[0xb8] == 2u);
            ++depth;
            ++i;
        } else {
            i = sub_end;
        }
    }
}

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
                    tbl.parents[k]              = nullptr;
                    tbl.slots[k].parent         = nullptr;
                    tbl.slots[k].valid          = false;
                    tbl.slots[k].subtree_valid  = false;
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
        cur = *reinterpret_cast<uint8_t**>(cur + 0x90u);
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

        top.cur_node = *reinterpret_cast<uint8_t**>(n + 0x78u);

        const uint32_t my_idx = static_cast<uint32_t>(out_nodes.size());
        out_nodes.push_back({ n, my_idx + 1u, top.parent_idx });

        uint8_t* const child = *reinterpret_cast<uint8_t**>(n + 0x80u);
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

inline void s6_collect_render_list(
    const S6GuiCollectCtx& ctx,
    float                  parent_tx,
    float                  parent_ty,
    uint8_t*               first_node,
    const int32_t*         clip_rect)
{
    const bool first_breaks_clip = (first_node[0xb8] == 2u);
    S6SiblingMirrorTable* const tbl = ctx.mirrors;
    uint8_t* const parent = *reinterpret_cast<uint8_t**>(first_node + 0x90u);
    const bool can_mirror =
        (tbl != nullptr) &&
        (parent != nullptr) &&
        (*reinterpret_cast<uint8_t**>(parent + 0x80u) == first_node);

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
            uint8_t* const cur_tail      = *reinterpret_cast<uint8_t**>(parent + 0x88u);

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
                        using VisFn = uint8_t(MTS_FASTCALL*)(void*);
                        visible = reinterpret_cast<VisFn>(vt[0x78 / 8])(node);
                    }

                    bool has_vis_children = ((vm & 0x02u) != 0u);
                    if ((vm & 0x08u) != 0u) {
                        using VisFn = uint8_t(MTS_FASTCALL*)(void*);
                        has_vis_children = (reinterpret_cast<VisFn>(vt[0x2b8 / 8])(node) != 0u);
                    }

                    if (visible == 0u && !has_vis_children) {
                        if (ctx.metrics) {
                            ++ctx.metrics->nodes_skipped;
                        }
                        continue;
                    }

                    const float tx = parent_tx + *reinterpret_cast<const float*>(node + 0x60u);
                    const float ty = parent_ty + *reinterpret_cast<const float*>(node + 0x64u);
                    *reinterpret_cast<float*>(node + 0x68u) = tx;
                    *reinterpret_cast<float*>(node + 0x6cu) = ty;

                    if (visible != 0u) {
                        s6_emit_visible_gui_node(ctx, node, vt, clip_rect, first_breaks_clip);
                    }

                    if (has_vis_children) {
                        s6_recurse_gui_children(ctx, node, tx, ty, clip_rect);
                    }

                    if (tbl->dirty_epoch[slot].load(std::memory_order_relaxed) != cur_epoch) {
                        ++tbl->reentrant_bails;
                        m.valid = false;
                        uint8_t* const next_live = *reinterpret_cast<uint8_t**>(node + 0x78u);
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
            uint8_t* const post_head  = *reinterpret_cast<uint8_t**>(parent + 0x80u);
            uint8_t* const post_tail  = *reinterpret_cast<uint8_t**>(parent + 0x88u);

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

void s6_cull_icons_core(
    uint8_t* const*             icons,
    int32_t                     count,
    S6CullIconsScratch&         scratch,
    const S6CullIconsCallbacks& cb,
    S6CullIconsMetrics*         metrics)
{
    if (!icons || count <= 0) return;

    for (int g = 0; g < 5; ++g) {
        scratch.buckets[g].clear();
    }

    uint64_t gal_skipped = 0;

    for (int32_t i = 0; i < count; ++i) {
        if (i + 4 < count) {
            s6_prefetch_t0(icons[i + 4]);
        }
        uint8_t* const icon = icons[i];
        icon[0x84] = 0u;

        auto* const vt = *reinterpret_cast<uintptr_t**>(icon);

        uint8_t should_cull = 0u;
        const uintptr_t f_sc = vt[0x60 / 8];
        if (f_sc == cb.fn_should_cull_fast && cb.fn_should_cull_fast != 0u) {
            should_cull = icon[0x10];
        } else {
            using ShouldCullFn = uint8_t(MTS_FASTCALL*)(void*);
            should_cull = reinterpret_cast<ShouldCullFn>(f_sc)(icon);
        }
        if (should_cull == 0u) continue;

        const uintptr_t f_grp = vt[0x30 / 8];
        if (f_grp == cb.fn_gal_group_fast && cb.fn_gal_group_fast != 0u) {
            ++gal_skipped;
            continue;
        }
        using GetGroupFn = int32_t(MTS_FASTCALL*)(void*);
        const uint32_t grp = static_cast<uint32_t>(reinterpret_cast<GetGroupFn>(f_grp)(icon));
        if (grp >= 5u) {
            ++gal_skipped;
            continue;
        }

        float rect[4] = {};
        using GetRectFn = void(MTS_FASTCALL*)(void*, float*);
        reinterpret_cast<GetRectFn>(vt[0x40 / 8])(icon, rect);
        scratch.buckets[grp].push_back({ icon, rect[0], rect[1], rect[2], rect[3] });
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
                    s6_recompute_cluster_bounds(c, b);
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
                            s6_recompute_cluster_bounds(cj, bj);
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
            s6_prefetch_t0(elems[i + 12]);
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
            using UpdateFn = void(MTS_FASTCALL*)(void*, void*);
            reinterpret_cast<UpdateFn>(f38)(el, mouse);
        }

        el[0x11] = el[0x10];
        el[0x10] = 0u;

        const uintptr_t fd0 = vt[0xd0 / 8];
        if (fd0 == fn_false_vd0 && fn_false_vd0 != 0u) {
            ++devd0;
        } else {
            using CanFocusFn = uint8_t(MTS_FASTCALL*)(void*);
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
                using UpdateFn = void(MTS_FASTCALL*)(void*, void*);
                reinterpret_cast<UpdateFn>(f38)(el, mouse);
            }

            el[0x11] = el[0x10];
            el[0x10] = 0u;

            const uintptr_t fd0 = vt[0xd0 / 8];
            if (fd0 == fn_false_vd0 && fn_false_vd0 != 0u) {
                ++devd0;
            } else {
                using CanFocusFn = uint8_t(MTS_FASTCALL*)(void*);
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
