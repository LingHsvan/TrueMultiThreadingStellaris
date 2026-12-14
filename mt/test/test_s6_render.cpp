#include "test_pal.h"
#include "opt_s6_render.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>

namespace {

static int g_checks = 0;
static int g_fails  = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        ++g_checks;                                                                \
        if (!(cond)) {                                                             \
            ++g_fails;                                                             \
            std::printf("[FAIL] %s (line %d)\n", (msg), __LINE__);                 \
        }                                                                          \
    } while (0)

static uint32_t xorshift32(uint32_t& s) {
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    return s;
}

// ============================================================================
// Test 1: S6R2a CMapIconManager::CullIcons bit-exact parity vs vanilla 5-pass
// ============================================================================

struct alignas(8) FakeMapIcon {
    uintptr_t* vtable;
    uint8_t    pad08[8];
    uint8_t    should_cull; // +0x10
    uint8_t    pad11[0x6b];
    float      out_x;       // +0x7c
    float      out_y;       // +0x80
    uint8_t    clustered;   // +0x84
    uint8_t    pad85[3];
    // Test payload
    int32_t    group;
    float      rect[4];
};
static_assert(offsetof(FakeMapIcon, should_cull) == 0x10);
static_assert(offsetof(FakeMapIcon, clustered)   == 0x84);

static uint8_t MTS_FASTCALL fake_should_cull_fast(void* p) {
    return static_cast<FakeMapIcon*>(p)->should_cull;
}
static uint8_t MTS_FASTCALL fake_should_cull_custom(void* p) {
    return static_cast<FakeMapIcon*>(p)->should_cull;
}
static int32_t MTS_FASTCALL fake_gal_group_5(void*) {
    return 5;
}
static int32_t MTS_FASTCALL fake_get_group(void* p) {
    return static_cast<FakeMapIcon*>(p)->group;
}
static void MTS_FASTCALL fake_get_rect(void* p, float* out4) {
    std::memcpy(out4, static_cast<FakeMapIcon*>(p)->rect, 16);
}

struct AppliedClusterSnap {
    int32_t count;
    float   bx, by, bw, bh;
    std::vector<void*> icons;
};

static std::vector<AppliedClusterSnap> g_ref_applied;
static std::vector<AppliedClusterSnap> g_opt_applied;

static void MTS_FASTCALL record_ref_cluster(mts::S6IconCluster* c) {
    if (c->count <= 1) {
        if (c->count == 1) {
            static_cast<uint8_t*>(c->entries[0].icon)[0x84] = 0u;
        }
        return;
    }
    AppliedClusterSnap snap{};
    snap.count = c->count;
    snap.bx = c->bx; snap.by = c->by; snap.bw = c->bw; snap.bh = c->bh;
    for (int32_t i = 0; i < c->count; ++i) {
        snap.icons.push_back(c->entries[i].icon);
        static_cast<uint8_t*>(c->entries[i].icon)[0x84] = 1u;
    }
    g_ref_applied.push_back(std::move(snap));
}

static void MTS_FASTCALL record_opt_cluster(mts::S6IconCluster* c) {
    AppliedClusterSnap snap{};
    snap.count = c->count;
    snap.bx = c->bx; snap.by = c->by; snap.bw = c->bw; snap.bh = c->bh;
    for (int32_t i = 0; i < c->count; ++i) {
        snap.icons.push_back(c->entries[i].icon);
        static_cast<uint8_t*>(c->entries[i].icon)[0x84] = 1u;
    }
    g_opt_applied.push_back(std::move(snap));
}

static void vanilla_recompute_bounds(mts::S6IconCluster& c) {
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

static void vanilla_cull_icons_ref(uint8_t* const* icons, int32_t count) {
    for (int32_t i = 0; i < count; ++i) icons[i][0x84] = 0u;
    std::vector<mts::S6IconCluster> clusters(static_cast<size_t>(count));

    for (int32_t g = 0; g < 5; ++g) {
        int32_t nc = 0;
        for (int32_t i = 0; i < count; ++i) {
            auto* icon = icons[i];
            auto* vt = *reinterpret_cast<uintptr_t**>(icon);
            auto fn_sc = reinterpret_cast<uint8_t(MTS_FASTCALL*)(void*)>(vt[0x60 / 8]);
            if (!fn_sc(icon)) continue;
            auto fn_gr = reinterpret_cast<int32_t(MTS_FASTCALL*)(void*)>(vt[0x30 / 8]);
            if (fn_gr(icon) != g) continue;
            float r[4];
            auto fn_rc = reinterpret_cast<void(MTS_FASTCALL*)(void*, float*)>(vt[0x40 / 8]);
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

static void test_s6r2a_cull_icons() {
    uintptr_t vt_gal[16] = {};
    vt_gal[0x30 / 8] = reinterpret_cast<uintptr_t>(&fake_gal_group_5);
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
        ic.clustered = 1u; // prove it gets cleared!
        if (i < 3500) {
            ic.vtable      = vt_gal;
            ic.should_cull = 1u;
            ic.group       = 5;
        } else {
            ic.vtable      = (i % 5 == 0) ? vt_custom : vt_norm;
            ic.should_cull = ((xorshift32(rng) % 10u) != 0u) ? 1u : 0u;
            ic.group       = static_cast<int32_t>(xorshift32(rng) % 5u);
            // Mix dense hotspots (triggering >32 cap & transitive merges) and sparse singletons
            if (i < 4200) {
                const int32_t cluster_id = static_cast<int32_t>(xorshift32(rng) % 12u);
                ic.rect[0] = static_cast<float>(cluster_id * 100) + static_cast<float>(xorshift32(rng) % 40u);
                ic.rect[1] = static_cast<float>((cluster_id % 4) * 100) + static_cast<float>(xorshift32(rng) % 40u);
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

    mts::S6CullIconsScratch scratch{};
    mts::S6CullIconsCallbacks cb{};
    cb.fn_should_cull_fast = reinterpret_cast<uintptr_t>(&fake_should_cull_fast);
    cb.fn_gal_group_fast   = reinterpret_cast<uintptr_t>(&fake_gal_group_5);
    cb.apply_cluster       = &record_opt_cluster;

    mts::S6CullIconsMetrics met{};
    g_opt_applied.clear();
    mts::s6_cull_icons_core(ptrs.data(), kN, scratch, cb, &met);

    CHECK(met.icons_scanned == static_cast<uint64_t>(kN), "S6R2a scanned all 5000 icons");
    CHECK(met.gal_icons_skipped == 3500u, "S6R2a fast-skipped all 3500 GalacticObjMapIcons");
    CHECK(met.singletons_elided > 500u, "S6R2a elided singleton ApplyCluster calls");
    CHECK(g_ref_applied.size() == g_opt_applied.size(), "S6R2a cluster count matches vanilla");
    CHECK(g_opt_applied.size() > 20u, "S6R2a formed multi-icon clusters");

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
    CHECK(exact, "S6R2a clusters & AABBs are 100% bit-identical to vanilla 5-pass");

    bool flags_ok = true;
    for (int32_t i = 0; i < kN; ++i) {
        if (pool[i].clustered != ref_flags[i]) {
            flags_ok = false;
            break;
        }
    }
    CHECK(flags_ok, "S6R2a icon[0x84] flags are 100% identical to vanilla");

    // Verify scratch buffer capacity reuse on second frame (zero re-alloc)
    const void* prev_cluster_ptr = scratch.clusters.data();
    const void* prev_box_ptr     = scratch.boxes.data();
    g_opt_applied.clear();
    mts::s6_cull_icons_core(ptrs.data(), kN, scratch, cb, &met);
    CHECK(scratch.clusters.data() == prev_cluster_ptr && scratch.boxes.data() == prev_box_ptr,
          "S6R2a persistent scratch performs zero heap reallocations on subsequent frames");
}

// ============================================================================
// Test 2: S6R1 CGuiGraphics::CollectRenderObjects bit-exact parity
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

static void MTS_FASTCALL fake_carray_push_slow(void* arr_p, void** elem) {
    auto* a = static_cast<FakeCArray*>(arr_p);
    int32_t new_cap = (a->cap > 0) ? (a->cap * 2) : 8;
    a->backing.resize(static_cast<size_t>(new_cap));
    a->data = a->backing.data();
    a->cap  = new_cap;
    a->data[a->size++] = *elem;
}

struct alignas(8) FakeGuiNode {
    uintptr_t* vtable;      // +0x00
    uint8_t    pad08[0x4e];
    uint8_t    always_hover;// +0x56
    uint8_t    pad57[0x09];
    float      lx, ly;      // +0x60, +0x64
    float      gx, gy;      // +0x68, +0x6c
    uint8_t    pad70[0x08];
    FakeGuiNode* next;      // +0x78
    FakeGuiNode* child;     // +0x80
    FakeGuiNode* last_child;// +0x88
    FakeGuiNode* parent;    // +0x90
    uint64_t   hover_tag;   // +0x98
    uint8_t    pada0[0x08];
    int32_t    scissor[4];  // +0xa8
    uint8_t    clip_mode;   // +0xb8 (0=inherit, 1=intersect, 2=reset)
    uint8_t    visible;     // +0xb9
    uint8_t    padba;
    uint8_t    has_scissor; // +0xbb
    uint8_t    padbc[0x4c];
    uint8_t    children_vis;// +0x108
    uint8_t    pad109[0x6f];
    uint64_t   render_res;  // +0x178
    // Extra test metadata
    float      hit_ret;
};
static_assert(offsetof(FakeGuiNode, always_hover) == 0x56);
static_assert(offsetof(FakeGuiNode, lx)           == 0x60);
static_assert(offsetof(FakeGuiNode, gx)           == 0x68);
static_assert(offsetof(FakeGuiNode, next)         == 0x78);
static_assert(offsetof(FakeGuiNode, child)        == 0x80);
static_assert(offsetof(FakeGuiNode, last_child)   == 0x88);
static_assert(offsetof(FakeGuiNode, parent)       == 0x90);
static_assert(offsetof(FakeGuiNode, hover_tag)    == 0x98);
static_assert(offsetof(FakeGuiNode, scissor)      == 0xa8);
static_assert(offsetof(FakeGuiNode, clip_mode)    == 0xb8);
static_assert(offsetof(FakeGuiNode, visible)      == 0xb9);
static_assert(offsetof(FakeGuiNode, has_scissor)  == 0xbb);
static_assert(offsetof(FakeGuiNode, children_vis) == 0x108);
static_assert(offsetof(FakeGuiNode, render_res)   == 0x178);

static uint8_t  MTS_FASTCALL gui_is_vis_fast(void* p) { return static_cast<FakeGuiNode*>(p)->visible; }
static uint8_t  MTS_FASTCALL gui_is_vis_custom(void* p) { return static_cast<FakeGuiNode*>(p)->visible; }
static uint8_t  MTS_FASTCALL gui_cvis_fast(void* p) { return static_cast<FakeGuiNode*>(p)->children_vis; }
static uint8_t  MTS_FASTCALL gui_ret_true(void*) { return 1u; }
static uint8_t  MTS_FASTCALL gui_ret_false(void*) { return 0u; }
static uint32_t MTS_FASTCALL gui_ret_zero32(void*) { return 0u; }
static uint8_t  MTS_FASTCALL gui_sr_ptr(void* p) { return static_cast<FakeGuiNode*>(p)->render_res != 0u ? 1u : 0u; }
static float    MTS_FASTCALL gui_hit_test(void* p, uint64_t, const void*, void*, const void*, uint8_t) {
    return static_cast<FakeGuiNode*>(p)->hit_ret;
}
static mts::S6SiblingMirrorTable* g_reentrant_tbl    = nullptr;
static void*                      g_reentrant_parent = nullptr;
static uint32_t                   g_reentrant_hits   = 0u;
static float MTS_FASTCALL gui_hit_test_reentrant(void* p, uint64_t a2, const void* a3, void* a4, const void* a5, uint8_t a6) {
    if (g_reentrant_tbl && g_reentrant_parent && ++g_reentrant_hits == 5u) {
        mts::s6_mirror_invalidate_parent(*g_reentrant_tbl, g_reentrant_parent, false);
    }
    return gui_hit_test(p, a2, a3, a4, a5, a6);
}

static void fake_8slice_prescan_dispatch(
    uint8_t* const*                   siblings,
    uint8_t*                          vis_mask,
    uint32_t                          count,
    const mts::S6GuiCollectCallbacks& cb,
    void*)
{
    for (uint32_t w = 0u; w < 8u; ++w) {
        const uint32_t b = static_cast<uint32_t>((static_cast<uint64_t>(count) * w) / 8u);
        const uint32_t e = static_cast<uint32_t>((static_cast<uint64_t>(count) * (w + 1u)) / 8u);
        if (b < e) {
            mts::s6_prescan_siblings_slice(siblings, vis_mask, b, e, cb);
        }
    }
}

static void fake_8slice_subtree_prescan_dispatch(
    const mts::S6FlatGuiNode*         nodes,
    uint8_t*                          vis_mask,
    uint32_t                          count,
    const mts::S6GuiCollectCallbacks& cb,
    void*)
{
    for (uint32_t w = 0u; w < 8u; ++w) {
        const uint32_t b = static_cast<uint32_t>((static_cast<uint64_t>(count) * w) / 8u);
        const uint32_t e = static_cast<uint32_t>((static_cast<uint64_t>(count) * (w + 1u)) / 8u);
        if (b < e) {
            mts::s6_prescan_subtree_slice(nodes, vis_mask, b, e, cb);
        }
    }
}

static void vanilla_collect_ref(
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
        uint8_t vis = reinterpret_cast<uint8_t(MTS_FASTCALL*)(void*)>(vt[0x78 / 8])(n);
        bool cvis = false;
        if (n->child != nullptr) {
            cvis = reinterpret_cast<uint8_t(MTS_FASTCALL*)(void*)>(vt[0x2b8 / 8])(n) != 0u;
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
            if (clip_rect != nullptr && first_node->clip_mode != 2u) {
                int32_t r[4];
                if (n->clip_mode == 1u) {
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
            if (reinterpret_cast<uint8_t(MTS_FASTCALL*)(void*)>(vt[0x60 / 8])(n)) {
                (void)reinterpret_cast<uint32_t(MTS_FASTCALL*)(void*)>(vt[0x48 / 8])(n);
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
                    const int32_t mx_i = static_cast<int32_t>(*reinterpret_cast<const float*>(gfx + 0x350u));
                    const float mx_f = (static_cast<float>(mx_i) * (*reinterpret_cast<const float*>(gfx + 0x84u)) /
                        static_cast<float>(*reinterpret_cast<const int32_t*>(gfx + 0x28u))) *
                        static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const uint32_t*>(gfx + 0x2f4u))) +
                        static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const uint32_t*>(gfx + 0x300u)));
                    const int32_t my_i = static_cast<int32_t>(*reinterpret_cast<const float*>(gfx + 0x354u));
                    const float my_f = (static_cast<float>(my_i) * (*reinterpret_cast<const float*>(gfx + 0x88u)) /
                        static_cast<float>(*reinterpret_cast<const int32_t*>(gfx + 0x2cu))) *
                        static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const uint32_t*>(gfx + 0x2f0u))) +
                        static_cast<float>(static_cast<int64_t>(*reinterpret_cast<const uint32_t*>(gfx + 0x304u)));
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
                    float res = reinterpret_cast<float(MTS_FASTCALL*)(void*, uint64_t, const void*, void*, const void*, uint8_t)>(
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
            if (n->clip_mode == 2u) cclip = nullptr;
            else if (n->clip_mode == 1u) {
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

static void test_s6r1_collect_render_objects() {
    uintptr_t vt_std[0x300 / 8] = {};
    vt_std[0x48 / 8]  = reinterpret_cast<uintptr_t>(&gui_ret_zero32);
    vt_std[0x60 / 8]  = reinterpret_cast<uintptr_t>(&gui_ret_true);
    vt_std[0x78 / 8]  = reinterpret_cast<uintptr_t>(&gui_is_vis_fast);
    vt_std[0x90 / 8]  = reinterpret_cast<uintptr_t>(&gui_hit_test);
    vt_std[0x2b8 / 8] = reinterpret_cast<uintptr_t>(&gui_cvis_fast);

    uintptr_t vt_alt[0x300 / 8] = {};
    vt_alt[0x48 / 8]  = reinterpret_cast<uintptr_t>(&gui_ret_zero32);
    vt_alt[0x60 / 8]  = reinterpret_cast<uintptr_t>(&gui_sr_ptr);
    vt_alt[0x78 / 8]  = reinterpret_cast<uintptr_t>(&gui_is_vis_custom);
    vt_alt[0x90 / 8]  = reinterpret_cast<uintptr_t>(&gui_hit_test);
    vt_alt[0x2b8 / 8] = reinterpret_cast<uintptr_t>(&gui_ret_true);

    uintptr_t vt_norender[0x300 / 8] = {};
    vt_norender[0x48 / 8]  = reinterpret_cast<uintptr_t>(&gui_ret_zero32);
    vt_norender[0x60 / 8]  = reinterpret_cast<uintptr_t>(&gui_ret_false);
    vt_norender[0x78 / 8]  = reinterpret_cast<uintptr_t>(&gui_is_vis_fast);
    vt_norender[0x90 / 8]  = reinterpret_cast<uintptr_t>(&gui_hit_test);
    vt_norender[0x2b8 / 8] = reinterpret_cast<uintptr_t>(&gui_cvis_fast);

    // Build 4000 top-level map-icon containers (85% hidden!), each with 2 children = 12,000 nodes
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
        r.clip_mode    = static_cast<uint8_t>(i % 3);
        r.scissor[0]   = 100; r.scissor[1] = 100; r.scissor[2] = 1500; r.scissor[3] = 900;
        r.hover_tag    = (i % 4 == 0) ? 1u : 0u;
        r.always_hover = (i % 23 == 0) ? 1u : 0u;
        r.render_res   = (i % 2 == 0) ? 1u : 0u;
        r.hit_ret      = (i % 31 == 0) ? std::numeric_limits<float>::quiet_NaN()
                       : ((i % 5 == 0) ? 1.5f : 0.0f);

        c1.vtable = vt_std; c1.visible = 1u; c1.lx = 5.0f; c1.ly = -3.0f;
        c1.hover_tag = 1u; c1.hit_ret = (i % 7 == 0) ? 0.25f : 0.0f;
        c1.clip_mode = (i % 5 == 0) ? 1u : 0u;
        c1.scissor[0] = 200; c1.scissor[1] = 150; c1.scissor[2] = 1400; c1.scissor[3] = 850;

        c2.vtable = vt_alt; c2.visible = (i % 2 == 0) ? 1u : 0u; c2.lx = 12.0f; c2.ly = 8.0f;
        c2.render_res = (i % 3 == 0) ? 1u : 0u;
        c2.hover_tag = 1u; c2.hit_ret = 0.0f;
    }

    // Clone into nodes_opt and link both trees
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
    *reinterpret_cast<int32_t*>(gfx + 0x28u)  = 1920;
    *reinterpret_cast<int32_t*>(gfx + 0x2cu)  = 1080;
    *reinterpret_cast<float*>(gfx + 0x84u)    = 1.0f;
    *reinterpret_cast<float*>(gfx + 0x88u)    = 1.0f;
    *reinterpret_cast<uint32_t*>(gfx + 0x2f0u) = 1080u;
    *reinterpret_cast<uint32_t*>(gfx + 0x2f4u) = 1920u;
    *reinterpret_cast<uint32_t*>(gfx + 0x300u) = 0u;
    *reinterpret_cast<uint32_t*>(gfx + 0x304u) = 0u;
    *reinterpret_cast<float*>(gfx + 0x350u)   = 640.0f;
    *reinterpret_cast<float*>(gfx + 0x354u)   = 420.0f;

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
    mts::S6GuiCollectCallbacks cb{};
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

    mts::S6GuiCollectMetrics met{};
    mts::s6_collect_render_objects_core(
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
    check_indices(ref_r, opt_r, "S6R1 out_render exact node sequence matches vanilla");
    check_indices(ref_h, opt_h, "S6R1 out_hover exact node sequence matches vanilla");
    check_indices(ref_e, opt_e, "S6R1 out_extra exact node sequence matches vanilla");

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

    // Stage 6.5 S6R1v3: Per-Parent Direct-Sibling Mirror + 8-Slice Parallel Pre-Scan Parity!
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
            r.clip_mode    = static_cast<uint8_t>(i % 3);
            r.scissor[0]   = 100; r.scissor[1] = 100; r.scissor[2] = 1500; r.scissor[3] = 900;
            r.hover_tag    = (i % 4 == 0) ? 1u : 0u;
            r.always_hover = (i % 23 == 0) ? 1u : 0u;
            r.render_res   = (i % 2 == 0) ? 1u : 0u;
            r.hit_ret      = (i % 31 == 0) ? std::numeric_limits<float>::quiet_NaN()
                           : ((i % 5 == 0) ? 1.5f : 0.0f);
            c1.vtable = vt_std; c1.visible = 1u; c1.lx = 5.0f; c1.ly = -3.0f;
            c1.hover_tag = 1u; c1.hit_ret = (i % 7 == 0) ? 0.25f : 0.0f;
            c1.clip_mode = (i % 5 == 0) ? 1u : 0u;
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

    mts::S6SiblingMirrorTable mirror_tbl{};
    mirror_tbl.prescan_dispatch         = &fake_8slice_prescan_dispatch;
    mirror_tbl.subtree_prescan_dispatch = &fake_8slice_subtree_prescan_dispatch;

    auto run_mir_frame = [&](bool use_reentrant_hit, const char* tag) {
        reset_mir_tree(use_reentrant_hit);
        FakeCArray mr, mh, me;
        mr.init(16); mh.init(16); me.init(16);
        uint32_t mcnt = 0;
        cb.visible_counter = &mcnt;
        mts::S6GuiCollectMetrics mmet{};
        mts::s6_collect_render_objects_core(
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

    // Frame 1: promotes giant container_parent (4000 direct siblings)
    run_mir_frame(false, "S6R1v4 Frame 1 promote matches vanilla bit-for-bit");
    CHECK(mirror_tbl.active_count.load() == 1u && mirror_tbl.subtree_active_count.load() == 1u,
          "S6R1v4 Frame 1 promoted giant parent in adaptive Subtree mode");

    // Frame 2: builds 12,000-node Flat-DFS subtree snapshot & runs 8-slice parallel pre-scan!
    run_mir_frame(false, "S6R1v4 Frame 2 Subtree Flat-DFS build+prescan matches vanilla bit-for-bit");
    CHECK(mirror_tbl.subtree_rebuilds == 1u && mirror_tbl.max_subtree_nodes_seen == static_cast<uint32_t>(kTotal) &&
          mirror_tbl.subtree_nodes_prescan == static_cast<uint64_t>(kTotal),
          "S6R1v4 Frame 2 captured and parallel-prescanned all 12000 subtree nodes");

    // Frame 3: CLEAN Subtree HIT (0 rebuilds)!
    run_mir_frame(false, "S6R1v4 Frame 3 Subtree HIT matches vanilla bit-for-bit");
    CHECK(mirror_tbl.subtree_hits == 1u && mirror_tbl.subtree_rebuilds == 1u,
          "S6R1v4 Frame 3 hit Subtree cache with zero rebuild");

    // Unrelated HUD node invalidation (not inside container_parent) must NOT invalidate container_parent!
    FakeGuiNode unrelated_hud{};
    std::memset(&unrelated_hud, 0, sizeof(unrelated_hud));
    mts::s6_mirror_invalidate_node(mirror_tbl, &unrelated_hud, false, false);
    run_mir_frame(false, "S6R1v4 Frame 4 after unrelated HUD churn still hits Subtree");
    CHECK(mirror_tbl.subtree_hits == 2u && mirror_tbl.subtree_rebuilds == 1u,
          "S6R1v4 unrelated HUD churn caused ZERO invalidations");

    // Repeated descendant churn under container_parent triggers auto-downgrade to 1-level Direct-Sibling Mirror!
    for (int strike = 0; strike < 4; ++strike) {
        mts::s6_mirror_invalidate_node(mirror_tbl, &nodes_mir[1], false, false); // grandchild!
        run_mir_frame(false, "S6R1v4 churn strike frame matches vanilla bit-for-bit");
    }
    CHECK(mirror_tbl.subtree_downgrades == 1u && mirror_tbl.subtree_active_count.load() == 0u,
          "S6R1v4 auto-downgraded churning container to 1-level Direct-Sibling Mirror");
    CHECK(mirror_tbl.rebuilds == 1u, "S6R1v4 captured 1-level direct siblings inline on downgrade frame");

    // Now in 1-level Direct-Sibling Mirror mode: grandchild churn causes ZERO invalidation!
    mts::s6_mirror_invalidate_node(mirror_tbl, &nodes_mir[1], false, false);
    run_mir_frame(false, "S6R1v4 downgraded 1-level HIT ignores grandchild churn bit-for-bit");
    CHECK(mirror_tbl.hits == 1u && mirror_tbl.nodes_prescanned == static_cast<uint64_t>(kRoots),
          "S6R1v4 downgraded 1-level Direct-Sibling Mirror hit cleanly with 8-slice pre-scan");

    // Re-entrancy test in 1-level mode: callback mutates container_parent mid-loop!
    g_reentrant_tbl    = &mirror_tbl;
    g_reentrant_parent = &container_parent;
    g_reentrant_hits   = 0u;
    run_mir_frame(true, "S6R1v4 1-level re-entrant mutation bailout matches vanilla bit-for-bit");
    CHECK(mirror_tbl.reentrant_bails == 1u, "S6R1v4 detected mid-loop re-entrant mutation and bailed cleanly");
    g_reentrant_tbl    = nullptr;
    g_reentrant_parent = nullptr;
    vt_std[0x90 / 8]   = reinterpret_cast<uintptr_t>(&gui_hit_test);

    // Parent destruction cleanly frees mirror slot (0 UAF)
    mts::s6_mirror_invalidate_parent(mirror_tbl, &container_parent, true);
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

static void    MTS_FASTCALL elem_noop_v38(void*, void*) {}
static void    MTS_FASTCALL elem_active_v38(void* p, void*) { ++static_cast<FakeGuiElem*>(p)->update_hits; }
static uint8_t MTS_FASTCALL elem_false_vd0(void*) { return 0u; }
static uint8_t MTS_FASTCALL elem_true_vd0(void*)  { return 1u; }

static void test_s6r3_gui_update_elements() {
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
    // Make sure 9123 is active & visible, 7777 is active & visible
    elems[7777].disabled = 0; elems[7777].enabled = 1;
    elems[9123].disabled = 0; elems[9123].enabled = 1;

    uint64_t scanned = 0, dev38 = 0, devd0 = 0;
    void* focus = mts::s6_gui_update_elements_core(
        ptrs.data(),
        kN,
        nullptr,
        reinterpret_cast<uintptr_t>(&elem_noop_v38),
        reinterpret_cast<uintptr_t>(&elem_false_vd0),
        &scanned,
        &dev38,
        &devd0);

    CHECK(scanned == static_cast<uint64_t>(kN), "S6R3 scanned all 10000 elements");
    CHECK(dev38 > 2500u, "S6R3 devirtualized noop vfn[+0x38] calls");
    CHECK(devd0 > 5000u, "S6R3 devirtualized return-false vfn[+0xd0] calls");
    CHECK(focus == &elems[9123], "S6R3 selected last focus-requesting element (9123)");
    CHECK(elems[7777].want_focus == 0u && elems[9123].want_focus == 0u, "S6R3 cleared want_focus on focusable widgets");
    CHECK(elems[9123].update_hits == 1u, "S6R3 invoked active vfn[+0x38]");
    CHECK(elems[9123].prev_state == 1u && elems[9123].cur_state == 0u, "S6R3 shifted cur_state -> prev_state");
    CHECK(elems[0].prev_state == 99u, "S6R3 skipped disabled/hidden element 0 untouched");

    // Stage 6.5 S6R3b-v2: 8-bucket filtered active scan parity!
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
    void* focus2 = mts::s6_gui_update_elements_filtered_core(
        ptrs2.data(), kN, buckets, 8u, nullptr,
        reinterpret_cast<uintptr_t>(&elem_noop_v38),
        reinterpret_cast<uintptr_t>(&elem_false_vd0),
        &sc2, &d38_2, &dd0_2);
    CHECK(focus2 == &elems2[9123], "S6R3b-v2 filtered focus matches serial");
    CHECK(sc2 == scanned && d38_2 == dev38 && dd0_2 == devd0, "S6R3b-v2 filtered counts match serial");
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
    CHECK(e_eq, "S6R3b-v2 filtered element mutations match serial bit-for-bit");
}

// ============================================================================
// Test 4: S6R4 Cached GetDoubleClickTime TTL evaluation
// ============================================================================

static uint32_t g_mock_dblclick_val   = 500u;
static uint32_t g_mock_dblclick_calls = 0u;
static uint32_t mock_query_dblclick() {
    ++g_mock_dblclick_calls;
    return g_mock_dblclick_val;
}

static void test_s6r4_dblclick_cache() {
    mts::S6DoubleClickCache cache{};
    g_mock_dblclick_val   = 500u;
    g_mock_dblclick_calls = 0u;

    CHECK(mts::s6_cached_dblclick_eval(1000u, 5000u, cache, &mock_query_dblclick) == 500u, "S6R4 initial query returns 500");
    CHECK(g_mock_dblclick_calls == 1u, "S6R4 initial query called OS once");

    g_mock_dblclick_val = 350u;
    CHECK(mts::s6_cached_dblclick_eval(5999u, 5000u, cache, &mock_query_dblclick) == 500u, "S6R4 cache hit within 5000ms TTL");
    CHECK(g_mock_dblclick_calls == 1u, "S6R4 zero syscalls during TTL");

    CHECK(mts::s6_cached_dblclick_eval(6000u, 5000u, cache, &mock_query_dblclick) == 350u, "S6R4 refreshes cleanly at TTL expiry");
    CHECK(g_mock_dblclick_calls == 2u, "S6R4 refreshed OS value once after TTL");
}

// ============================================================================
// Test 5: S6R5 Smart Galaxy-Map Fast-Forward Pacing State Machine
// ============================================================================

static void test_s6r5_pace_state_machine() {
    mts::S6PaceState st{};
    st.grace_qpc = 250; // 250 time units grace

    mts::S6PaceInput in{};
    in.window_active    = true;
    in.has_idler        = true;
    in.exiting          = false;
    in.viewed_system_id = -1; // Galaxy View
    in.game_paused      = 0u;
    in.game_speed       = 4;  // Fastest
    in.cam_vp[0]        = 1.0f;
    in.cam_pos[2]       = 500.0f;

    // 1. First frame initializes camera snapshot -> force immediate + grace
    in.now_qpc = 1000;
    auto d = mts::s6_eval_pace_state(in, st);
    CHECK(!d.is_minimized && d.force_immediate && !d.should_pace_ff, "S6R5 initial frame runs at native FPS");

    // 2. Within 250ms grace -> still native FPS
    in.now_qpc = 1200;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(!d.should_pace_ff, "S6R5 stays native FPS during grace window");

    // 3. After grace in stationary Galaxy View Fastest -> pace enabled!
    in.now_qpc = 1300;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(!d.is_minimized && d.should_pace_ff, "S6R5 paces stationary Galaxy View on Fastest");

    // 4. Switch to Solar System View (combat!) -> NEVER paced!
    in.now_qpc = 1400;
    in.viewed_system_id = 42;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(d.force_immediate && !d.should_pace_ff, "S6R5 switching into solar system immediately restores native FPS");

    in.now_qpc = 2000; // long after grace, stationary in solar system
    d = mts::s6_eval_pace_state(in, st);
    CHECK(!d.should_pace_ff, "S6R5 NEVER paces solar system view (full native combat FPS)");

    // 5. Return to Galaxy View -> grace then pace
    in.now_qpc = 2100;
    in.viewed_system_id = -1;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(d.force_immediate && !d.should_pace_ff, "S6R5 switching back to galaxy view triggers native grace");

    in.now_qpc = 2400;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(d.should_pace_ff, "S6R5 resumes galaxy pacing after grace");

    // 6. Pause game -> NEVER paced!
    in.now_qpc = 2500;
    in.game_paused = 1u;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(!d.should_pace_ff, "S6R5 NEVER paces when paused");

    // 7. Normal speed (speed=2) -> NEVER paced!
    in.game_paused = 0u;
    in.game_speed  = 2;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(!d.should_pace_ff, "S6R5 NEVER paces on Slow/Normal speed");

    // 8. Fast speed (speed=3) -> paced; camera pan immediately restores native FPS!
    in.game_speed = 3;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(d.should_pace_ff, "S6R5 paces stationary Galaxy View on Fast speed");

    in.now_qpc = 2600;
    in.cam_vp[12] = 12.5f;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(d.force_immediate && !d.should_pace_ff, "S6R5 camera VP movement immediately restores native FPS");

    in.now_qpc = 2900;
    in.user_input_active = true;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(d.force_immediate && !d.should_pace_ff, "S6R5 user input immediately restores native FPS");

    // 9. Minimized -> is_minimized=true; restore -> force_immediate=true!
    in.user_input_active = false;
    in.now_qpc = 3300;
    in.window_active = false;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(d.is_minimized, "S6R5 detects minimized window");

    in.now_qpc = 3400;
    in.window_active = true;
    d = mts::s6_eval_pace_state(in, st);
    CHECK(!d.is_minimized && d.force_immediate && !d.should_pace_ff, "S6R5 forces immediate native frame on alt-tab restore");

    // 10. S6R5b GPU/D3D11 periodic drain floor prevents unbounded memory growth when minimized or fast_hz==0
    mts::S6PaceDecision min_dec{};
    min_dec.is_minimized = true;
    bool is_min_skip = false;
    CHECK(!mts::s6_should_skip_outer_render(min_dec, 1000, 0, -1, 0, 250, 500, &is_min_skip) && !is_min_skip,
          "S6R5b allows initial drain frame when minimized with last_rendered_qpc==0");
    CHECK(mts::s6_should_skip_outer_render(min_dec, 1100, 1000, -1, 0, 250, 500, &is_min_skip) && is_min_skip,
          "S6R5b skips redundant minimized renders within 250ms drain window");
    CHECK(!mts::s6_should_skip_outer_render(min_dec, 1250, 1000, -1, 0, 250, 500, &is_min_skip) && !is_min_skip,
          "S6R5b forces periodic minimized drain frame at >=250ms to flush D3D11/Gfx queues");

    mts::S6PaceDecision ff_dec{};
    ff_dec.should_pace_ff = true;
    CHECK(mts::s6_should_skip_outer_render(ff_dec, 1300, 1000, 0, 0, 250, 500, &is_min_skip) && !is_min_skip,
          "S6R5b skips fast_hz==0 frames within 500ms drain window");
    CHECK(!mts::s6_should_skip_outer_render(ff_dec, 1500, 1000, 0, 0, 250, 500, &is_min_skip),
          "S6R5b forces periodic drain frame at >=500ms even when fast_hz==0");
    CHECK(mts::s6_should_skip_outer_render(ff_dec, 1080, 1000, 10, 100, 250, 500, &is_min_skip),
          "S6R5b honors fast_hz=10 pacing interval (<100ms skips)");
    CHECK(!mts::s6_should_skip_outer_render(ff_dec, 1100, 1000, 10, 100, 250, 500, &is_min_skip),
          "S6R5b honors fast_hz=10 pacing interval (>=100ms renders)");
    CHECK(!mts::s6_should_skip_outer_render(ff_dec, 1001, 1000, -1, 0, 250, 500, &is_min_skip),
          "S6R5b never skips visible frames when fast_hz==-1");
}

// ============================================================================
// Test 6: S6R6 O(N) all_icons Compaction & S6R7 Smooth-Interact Tick Deferral
// ============================================================================

static void test_s6r6_and_s6r7() {
    // S6R6a: compact by vtable (Solar-System Entry O(N) bulk prune)
    struct Obj { uintptr_t vt; int id; };
    constexpr uintptr_t kGalVt   = 0x142661ce0ULL;
    constexpr uintptr_t kFleetVt = 0x142662000ULL;
    std::vector<Obj> objs(5000);
    std::vector<void*> arr(5000), expected;
    for (int i = 0; i < 5000; ++i) {
        objs[i].vt = (i % 5 == 0) ? kFleetVt : kGalVt;
        objs[i].id = i;
        arr[i] = &objs[i];
        if (objs[i].vt != kGalVt) expected.push_back(&objs[i]);
    }
    int32_t new_n = mts::s6_compact_ptrs_by_vtable(arr.data(), 5000, kGalVt);
    CHECK(new_n == static_cast<int32_t>(expected.size()) && new_n == 1000,
          "S6R6 compact_by_vtable removed all 4000 gal icons in O(N)");
    arr.resize(static_cast<size_t>(new_n));
    CHECK(arr == expected, "S6R6 compact_by_vtable preserved exact order of remaining icons");

    // S6R6b: compact by sorted set
    std::vector<const void*> drops;
    std::vector<void*> arr2 = expected, expected2;
    for (size_t i = 0; i < arr2.size(); ++i) {
        if (i % 7 == 0) drops.push_back(arr2[i]);
        else expected2.push_back(arr2[i]);
    }
    // Sort drops ascending by pointer value
    for (size_t i = 1; i < drops.size(); ++i) {
        auto key = drops[i];
        size_t j = i;
        while (j > 0 && drops[j - 1] > key) { drops[j] = drops[j - 1]; --j; }
        drops[j] = key;
    }
    int32_t new_n2 = mts::s6_compact_ptrs_by_sorted_set(arr2.data(), static_cast<int32_t>(arr2.size()), drops.data(), drops.size());
    CHECK(new_n2 == static_cast<int32_t>(expected2.size()), "S6R6 compact_by_sorted_set exact count");
    arr2.resize(static_cast<size_t>(new_n2));
    CHECK(arr2 == expected2, "S6R6 compact_by_sorted_set exact preserved order");

    // S6R7: smooth-interact tick deferral truth table
    mts::S6SmoothTickInput st{};
    st.now_qpc             = 1000;
    st.smooth_until_qpc    = 1400;
    st.last_tick_qpc       = 980;
    st.min_tick_interval   = 50;
    st.rendered_since_tick = 1;
    st.is_single_player    = true;
    st.window_active       = true;
    st.game_paused         = 0;
    st.game_speed          = 4;
    st.in_midtick          = 0;

    CHECK(mts::s6_should_defer_tick_for_smooth_interact(st), "S6R7 defers tick when <50ms elapsed in zoom burst");
    st.last_tick_qpc = 900; // 100ms elapsed >= 50ms, rendered_since_tick=1 -> allow!
    CHECK(!mts::s6_should_defer_tick_for_smooth_interact(st), "S6R7 allows tick once >=1 frame rendered and >=50ms elapsed");
    st.rendered_since_tick = 0; // 0 frames rendered since last tick -> defer!
    CHECK(mts::s6_should_defer_tick_for_smooth_interact(st), "S6R7 guarantees >=1 rendered frame between ticks");
    st.is_single_player = false; // MP -> NEVER defer!
    CHECK(!mts::s6_should_defer_tick_for_smooth_interact(st), "S6R7 auto-bypasses in multiplayer");
    st.is_single_player = true;
    st.game_speed = 2; // Normal speed -> NEVER defer!
    CHECK(!mts::s6_should_defer_tick_for_smooth_interact(st), "S6R7 auto-bypasses at Slow/Normal speed");
    st.game_speed = 4;
    st.now_qpc = 1500; // past smooth_until_qpc -> NEVER defer!
    CHECK(!mts::s6_should_defer_tick_for_smooth_interact(st), "S6R7 zero deferral after smooth window expires");
}

} // namespace

int main() {
    test_s6r2a_cull_icons();
    test_s6r1_collect_render_objects();
    test_s6r3_gui_update_elements();
    test_s6r4_dblclick_cache();
    test_s6r5_pace_state_machine();
    test_s6r6_and_s6r7();

    std::printf("[test_s6_render] %d/%d checks passed, %d failed\n",
                g_checks - g_fails, g_checks, g_fails);
    return (g_fails == 0) ? 0 : 1;
}
