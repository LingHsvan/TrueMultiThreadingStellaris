// Pure C++20 core algorithms for opt_s4_ai (shared by Windows opt_s4_ai.cpp
// and portable macOS/CTest kernel_s4_ai.cpp).

inline int64_t clamp_mod_val(int64_t val, int32_t mod_id, const uint8_t* mod_defs_base) noexcept {
    if (mod_defs_base != nullptr && mod_id >= 0) {
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(
            mod_defs_base + static_cast<size_t>(mod_id) * s4_ai_rva::kModDefStride + s4_ai_rva::kModDefFlagsOff);
        if ((flags >> 5) & 1u) {
            if (val < 0) return 0;
            if (val > s4_ai_rva::kFixedPointOne) return s4_ai_rva::kFixedPointOne;
        }
    }
    return val;
}

bool s4_ai_cpu_supports_avx2() noexcept {
#if defined(__aarch64__)
    return true;
#elif defined(_WIN32) || defined(__x86_64__) || defined(_M_X64)
    int info[4] = {};
    __cpuid(info, 0);
    if (info[0] < 7) return false;
    __cpuid(info, 1);
    const bool osxsave = (info[2] & (1 << 27)) != 0;
    const bool avx     = (info[2] & (1 << 28)) != 0;
    if (!osxsave || !avx) return false;
    const unsigned long long xcr0 = _xgetbv(0);
    if ((xcr0 & 0x6ULL) != 0x6ULL) return false;
    __cpuidex(info, 7, 0);
    return (info[1] & (1 << 5)) != 0;
#else
    return false;
#endif
}

int64_t s4_ai_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    // Exact bit-for-bit match to 0x00f04007..0x00f04164 & 0x00f8a26a..0x00f8a2ea
    constexpr uint64_t kOff = 0x00000000b504f333ULL;
    constexpr uint64_t kLim = 0x000000016a09e666ULL;
    if ((static_cast<uint64_t>(a) + kOff) <= kLim &&
        (static_cast<uint64_t>(b) + kOff) <= kLim)
    {
        return (a * b) / s4_ai_rva::kFixedPointOne;
    }
    const int64_t hi  = (a >= b) ? a : b;
    const int64_t lo  = (a >= b) ? b : a;
    const int64_t q   = hi / s4_ai_rva::kFixedPointOne;
    const int64_t rem = hi - q * s4_ai_rva::kFixedPointOne;
    return q * lo + (rem * lo) / s4_ai_rva::kFixedPointOne;
}

void s4_ai_mod_lookup_3id(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    int32_t        id0,
    int32_t        id1,
    int32_t        id2,
    int64_t        out_vals[3],
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept
{
    out_vals[0] = 0;
    out_vals[1] = 0;
    out_vals[2] = 0;
    if (count <= 0 || !ids || !vals_stride16_qwords) return;

    int32_t f0 = (id0 == S4AiPlanetModCache::kEmptyKey) ? -2 : -1;
    int32_t f1 = (id1 == S4AiPlanetModCache::kEmptyKey) ? -2 : -1;
    int32_t f2 = (id2 == S4AiPlanetModCache::kEmptyKey) ? -2 : -1;
    int32_t i = 0;

#if defined(__aarch64__)
    if (use_avx2 && count >= 8) {
        const int32x4_t v0 = vdupq_n_s32(id0);
        const int32x4_t v1 = vdupq_n_s32(id1);
        const int32x4_t v2 = vdupq_n_s32(id2);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const int32x4_t cur0 = vld1q_s32(ids + i);
            const int32x4_t cur1 = vld1q_s32(ids + i + 4);
            const uint32x4_t c0a = vceqq_s32(cur0, v0), c0b = vceqq_s32(cur1, v0);
            const uint32x4_t c1a = vceqq_s32(cur0, v1), c1b = vceqq_s32(cur1, v1);
            const uint32x4_t c2a = vceqq_s32(cur0, v2), c2b = vceqq_s32(cur1, v2);
            const uint32x4_t any = vorrq_u32(vorrq_u32(vorrq_u32(c0a, c1a), c2a),
                                             vorrq_u32(vorrq_u32(c0b, c1b), c2b));
            if (vmaxvq_u32(any) != 0u) {
                for (int32_t k = 0; k < 8; ++k) {
                    const int32_t cur = ids[i + k];
                    if (f0 == -1 && cur == id0) f0 = i + k;
                    if (f1 == -1 && cur == id1) f1 = i + k;
                    if (f2 == -1 && cur == id2) f2 = i + k;
                }
                if (f0 != -1 && f1 != -1 && f2 != -1) break;
            }
        }
    }
#elif defined(_WIN32) || defined(__x86_64__) || defined(_M_X64)
    if (use_avx2 && count >= 8) {
        const __m256i v0 = _mm256_set1_epi32(id0);
        const __m256i v1 = _mm256_set1_epi32(id1);
        const __m256i v2 = _mm256_set1_epi32(id2);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const __m256i cur = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const __m256i c0  = _mm256_cmpeq_epi32(cur, v0);
            const __m256i c1  = _mm256_cmpeq_epi32(cur, v1);
            const __m256i c2  = _mm256_cmpeq_epi32(cur, v2);
            const int comb = _mm256_movemask_epi8(_mm256_or_si256(_mm256_or_si256(c0, c1), c2));
            if (comb != 0) {
                if (f0 == -1) {
                    const int m = _mm256_movemask_epi8(c0);
                    if (m != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m));
                        f0 = i + static_cast<int32_t>(bit >> 2);
                    }
                }
                if (f1 == -1) {
                    const int m = _mm256_movemask_epi8(c1);
                    if (m != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m));
                        f1 = i + static_cast<int32_t>(bit >> 2);
                    }
                }
                if (f2 == -1) {
                    const int m = _mm256_movemask_epi8(c2);
                    if (m != 0) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, static_cast<unsigned long>(m));
                        f2 = i + static_cast<int32_t>(bit >> 2);
                    }
                }
                if (f0 != -1 && f1 != -1 && f2 != -1) break;
            }
        }
        _mm256_zeroupper();
    }
#endif

    if (f0 == -1 || f1 == -1 || f2 == -1) {
        for (; i < count; ++i) {
            const int32_t cur = ids[i];
            if (f0 == -1 && cur == id0) f0 = i;
            if (f1 == -1 && cur == id1) f1 = i;
            if (f2 == -1 && cur == id2) f2 = i;
            if (f0 != -1 && f1 != -1 && f2 != -1) break;
        }
    }

    if (f0 >= 0) out_vals[0] = clamp_mod_val(vals_stride16_qwords[static_cast<size_t>(f0) * 2u], id0, mod_defs_base);
    if (f1 >= 0) out_vals[1] = clamp_mod_val(vals_stride16_qwords[static_cast<size_t>(f1) * 2u], id1, mod_defs_base);
    if (f2 >= 0) out_vals[2] = clamp_mod_val(vals_stride16_qwords[static_cast<size_t>(f2) * 2u], id2, mod_defs_base);
}

void S4AiPlanetModCache::build(
    uint64_t       gen,
    const void*    planet_ptr,
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    const uint8_t* mod_defs_base) noexcept
{
    pass_gen  = gen;
    planet    = planet_ptr;
    ids_ptr   = ids;
    ids_count = count;
    if (count > 700 || (count > 0 && (!ids || !vals_stride16_qwords))) {
        overflow = true;
        return;
    }
    overflow = false;
    for (uint32_t i = 0u; i < kTableSize; ++i) {
        keys[i] = kEmptyKey;
    }
    for (int32_t i = 0; i < count; ++i) {
        const int32_t k = ids[i];
        if (k == kEmptyKey) {
            overflow = true;
            return;
        }
        uint32_t slot = (static_cast<uint32_t>(k) * 2654435761u) & kTableMask;
        for (;;) {
            if (keys[slot] == k) {
                // Exact match to 0x002d4bc0: first occurrence wins!
                break;
            }
            if (keys[slot] == kEmptyKey) {
                keys[slot] = k;
                vals[slot] = clamp_mod_val(vals_stride16_qwords[static_cast<size_t>(i) * 2u], k, mod_defs_base);
                break;
            }
            slot = (slot + 1u) & kTableMask;
        }
    }
}

int64_t S4AiPlanetModCache::lookup(int32_t mod_id) const noexcept {
    if (mod_id == kEmptyKey) return 0;
    uint32_t slot = (static_cast<uint32_t>(mod_id) * 2654435761u) & kTableMask;
    for (;;) {
        const int32_t k = keys[slot];
        if (k == mod_id) return vals[slot];
        if (k == kEmptyKey) return 0;
        slot = (slot + 1u) & kTableMask;
    }
}

void S4AiMinHeap::push(int32_t node_idx, int64_t cost) noexcept {
    int32_t cur = size++;
    data[cur] = { cost, node_idx, 0 };
    pos_map[node_idx] = static_cast<int16_t>(cur);
    while (cur > 0) {
        const int32_t parent = (cur - 1) >> 1;
        if (data[cur].cost >= data[parent].cost) break;
        const S4AiHeapEntry tmp = data[cur];
        data[cur]    = data[parent];
        data[parent] = tmp;
        pos_map[data[cur].idx]    = static_cast<int16_t>(cur);
        pos_map[data[parent].idx] = static_cast<int16_t>(parent);
        cur = parent;
    }
}

void S4AiMinHeap::decrease_key(int32_t node_idx, int64_t new_cost) noexcept {
    int32_t cur = static_cast<int32_t>(pos_map[node_idx]);
    data[cur].cost = new_cost;
    while (cur > 0) {
        const int32_t parent = (cur - 1) >> 1;
        if (data[cur].cost >= data[parent].cost) break;
        const S4AiHeapEntry tmp = data[cur];
        data[cur]    = data[parent];
        data[parent] = tmp;
        pos_map[data[cur].idx]    = static_cast<int16_t>(cur);
        pos_map[data[parent].idx] = static_cast<int16_t>(parent);
        cur = parent;
    }
}

int32_t S4AiMinHeap::pop_min() noexcept {
    // Exact match to 0x00cbd700..0x00cbd81a (including right-child preference on equal tie!)
    const int32_t last = --size;
    const S4AiHeapEntry top = data[0];
    data[0]    = data[last];
    data[last] = top;
    pos_map[data[0].idx] = 0;

    int32_t cur = 0;
    for (;;) {
        const int32_t left  = (cur << 1) + 1;
        const int32_t right = left + 1;
        int32_t next = cur;
        if (right < size && data[right].cost < data[cur].cost) {
            next = (data[left].cost >= data[right].cost) ? right : left;
        } else if (left < size && data[left].cost < data[cur].cost) {
            next = left;
        }
        if (next == cur) break;
        const S4AiHeapEntry tmp = data[cur];
        data[cur]  = data[next];
        data[next] = tmp;
        pos_map[data[cur].idx]  = static_cast<int16_t>(cur);
        pos_map[data[next].idx] = static_cast<int16_t>(next);
        cur = next;
    }
    return top.idx;
}

bool s4_ai_run_resumable_dijkstra_selftest(uint32_t seed, uint32_t trials) {
    uint64_t rng = seed ? seed : 0x9e3779b97f4a7c15ULL;
    auto next_u32 = [&]() noexcept -> uint32_t {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return static_cast<uint32_t>(rng);
    };

    constexpr int32_t kN = 128;
    std::vector<std::vector<S4AiTestGraph::Edge>> adj(kN);
    std::vector<uint8_t> impassable(kN);

    auto run_fresh = [&](int32_t src, int32_t dst) -> S4AiTestDijkstraResult {
        std::vector<S4AiPathNode32> nodes(kN);
        std::vector<S4AiHeapEntry>  hbuf(kN);
        std::vector<int16_t>        hpos(kN, -1);
        std::vector<uint8_t>        st(kN, 0u);
        S4AiMinHeap heap{ hbuf.data(), hpos.data(), 0, kN };

        nodes[src] = { reinterpret_cast<void*>(static_cast<uintptr_t>(src + 1)), nullptr, 0LL, 0, 0u };
        st[src] = 1u;
        heap.push(src, 0LL);

        int32_t found = -1;
        while (heap.size > 0) {
            const int32_t u = heap.pop_min();
            st[u] = 2u;
            if (u == dst) { found = u; break; }
            for (const auto& e : adj[u]) {
                if (st[e.to] >= 2u || e.to == u || !e.edge_allowed) continue;
                if (impassable[e.to]) { st[e.to] = 3u; continue; }
                const int64_t cg = nodes[u].g_cost + e.cost;
                const uint32_t ch = nodes[u].hops + 1u;
                if (st[e.to] == 1u) {
                    if (cg < nodes[e.to].g_cost || (cg == nodes[e.to].g_cost && ch < nodes[e.to].hops)) {
                        nodes[e.to].parent = &nodes[u];
                        nodes[e.to].g_cost = cg;
                        nodes[e.to].is_bypass = e.is_bypass ? 1 : 0;
                        nodes[e.to].hops = ch;
                        heap.decrease_key(e.to, cg);
                    }
                } else {
                    st[e.to] = 1u;
                    nodes[e.to] = { reinterpret_cast<void*>(static_cast<uintptr_t>(e.to + 1)),
                                    &nodes[u], cg, e.is_bypass ? 1 : 0, ch };
                    heap.push(e.to, cg);
                }
            }
        }
        S4AiTestDijkstraResult out{};
        if (found >= 0) {
            out.cost = nodes[found].g_cost;
            for (const S4AiPathNode32* c = &nodes[found]; c != nullptr && out.path_len < 64; c = c->parent) {
                out.path[out.path_len]   = static_cast<int32_t>(reinterpret_cast<uintptr_t>(c->sys_ptr) - 1u);
                out.bypass[out.path_len] = static_cast<uint8_t>(c->is_bypass);
                ++out.path_len;
            }
        }
        return out;
    };

    for (uint32_t t = 0u; t < trials; ++t) {
        for (int32_t i = 0; i < kN; ++i) {
            adj[i].clear();
            impassable[i] = ((next_u32() % 10u) == 0u) ? 1u : 0u;
        }
        for (int32_t u = 0; u < kN; ++u) {
            const int32_t deg = 2 + static_cast<int32_t>(next_u32() % 5u);
            for (int32_t k = 0; k < deg; ++k) {
                const int32_t v = static_cast<int32_t>(next_u32() % static_cast<uint32_t>(kN));
                const bool is_bp = (next_u32() % 6u) == 0u;
                const int64_t cost = is_bp ? 0LL : static_cast<int64_t>((3u + (next_u32() % 3u)) * 25000u);
                const bool allowed = (next_u32() % 8u) != 0u;
                adj[u].push_back({ v, cost, is_bp, allowed });
            }
        }

        const int32_t src = static_cast<int32_t>(next_u32() % static_cast<uint32_t>(kN));
        std::vector<S4AiPathNode32> nodes(kN);
        std::vector<S4AiHeapEntry>  hbuf(kN);
        std::vector<int16_t>        hpos(kN, -1);
        std::vector<uint8_t>        st(kN, 0u);
        S4AiMinHeap heap{ hbuf.data(), hpos.data(), 0, kN };

        nodes[src] = { reinterpret_cast<void*>(static_cast<uintptr_t>(src + 1)), nullptr, 0LL, 0, 0u };
        st[src] = 1u;
        heap.push(src, 0LL);
        int32_t paused = -1;
        bool exhausted = false;

        auto expand_res = [&](int32_t u) {
            for (const auto& e : adj[u]) {
                if (st[e.to] >= 2u || e.to == u || !e.edge_allowed) continue;
                if (impassable[e.to]) { st[e.to] = 3u; continue; }
                const int64_t cg = nodes[u].g_cost + e.cost;
                const uint32_t ch = nodes[u].hops + 1u;
                if (st[e.to] == 1u) {
                    if (cg < nodes[e.to].g_cost || (cg == nodes[e.to].g_cost && ch < nodes[e.to].hops)) {
                        nodes[e.to].parent = &nodes[u];
                        nodes[e.to].g_cost = cg;
                        nodes[e.to].is_bypass = e.is_bypass ? 1 : 0;
                        nodes[e.to].hops = ch;
                        heap.decrease_key(e.to, cg);
                    }
                } else {
                    st[e.to] = 1u;
                    nodes[e.to] = { reinterpret_cast<void*>(static_cast<uintptr_t>(e.to + 1)),
                                    &nodes[u], cg, e.is_bypass ? 1 : 0, ch };
                    heap.push(e.to, cg);
                }
            }
        };

        for (uint32_t q = 0u; q < 24u; ++q) {
            const int32_t dst = (q == 0u) ? src : static_cast<int32_t>(next_u32() % static_cast<uint32_t>(kN));
            int32_t found = -1;
            if (st[dst] == 2u) {
                found = dst;
            } else if (st[dst] == 3u || exhausted) {
                found = -1;
            } else {
                if (paused >= 0) {
                    const int32_t p = paused;
                    paused = -1;
                    expand_res(p);
                }
                while (heap.size > 0) {
                    const int32_t u = heap.pop_min();
                    st[u] = 2u;
                    if (u == dst) { paused = u; found = u; break; }
                    expand_res(u);
                }
                if (found < 0) exhausted = true;
            }

            S4AiTestDijkstraResult res_out{};
            if (found >= 0) {
                res_out.cost = nodes[found].g_cost;
                for (const S4AiPathNode32* c = &nodes[found]; c != nullptr && res_out.path_len < 64; c = c->parent) {
                    res_out.path[res_out.path_len]   = static_cast<int32_t>(reinterpret_cast<uintptr_t>(c->sys_ptr) - 1u);
                    res_out.bypass[res_out.path_len] = static_cast<uint8_t>(c->is_bypass);
                    ++res_out.path_len;
                }
            }

            const S4AiTestDijkstraResult ref_out = run_fresh(src, dst);
            if (res_out.cost != ref_out.cost || res_out.path_len != ref_out.path_len) return false;
            for (int32_t i = 0; i < ref_out.path_len; ++i) {
                if (res_out.path[i] != ref_out.path[i] || res_out.bypass[i] != ref_out.bypass[i]) return false;
            }
        }
    }
    return true;
}

void s4_ai_stable_sort_by_key(
    void**        first,
    void**        last,
    S4AiDistKeyFn key_fn,
    void*         user_ctx)
{
    const ptrdiff_t n = last - first;
    if (n <= 1 || !key_fn) return;

    struct SortItem {
        int64_t  dist;
        uint32_t orig_idx;
        void*    ptr;
    };

    auto cmp_item = [](const SortItem& a, const SortItem& b) noexcept -> bool {
        if (a.dist != b.dist) return a.dist < b.dist;
        return a.orig_idx < b.orig_idx;
    };

    constexpr ptrdiff_t kStackCap = 256;
    if (n <= kStackCap) {
        SortItem items[kStackCap];
        for (ptrdiff_t i = 0; i < n; ++i) {
            items[i] = { key_fn(first[i], user_ctx), static_cast<uint32_t>(i), first[i] };
        }
        std::sort(items, items + n, cmp_item);
        for (ptrdiff_t i = 0; i < n; ++i) {
            first[i] = items[i].ptr;
        }
    } else {
        std::vector<SortItem> items(static_cast<size_t>(n));
        for (ptrdiff_t i = 0; i < n; ++i) {
            items[static_cast<size_t>(i)] = { key_fn(first[i], user_ctx), static_cast<uint32_t>(i), first[i] };
        }
        std::sort(items.begin(), items.end(), cmp_item);
        for (ptrdiff_t i = 0; i < n; ++i) {
            first[i] = items[static_cast<size_t>(i)].ptr;
        }
    }
}

bool s4_ai_decode_scope_mask_stub(const uint8_t* code, size_t max_len, uint64_t* out_mask) noexcept {
    if (!code || !out_mask) return false;
    // Pattern 1: 33 c0 c3 (xor eax, eax; ret) or 31 c0 c3
    if (max_len >= 3u && (code[0] == 0x33u || code[0] == 0x31u) && code[1] == 0xc0u && code[2] == 0xc3u) {
        *out_mask = 0ULL;
        return true;
    }
    // Pattern 2: b8 <imm32> c3 (mov eax, imm32; ret) -> zero-extended 64-bit
    if (max_len >= 6u && code[0] == 0xb8u && code[5] == 0xc3u) {
        uint32_t imm32 = 0;
        std::memcpy(&imm32, code + 1, sizeof(imm32));
        *out_mask = static_cast<uint64_t>(imm32);
        return true;
    }
    // Pattern 3: 48 b8 <imm64> c3 (movabs rax, imm64; ret)
    if (max_len >= 11u && code[0] == 0x48u && code[1] == 0xb8u && code[10] == 0xc3u) {
        uint64_t imm64 = 0;
        std::memcpy(&imm64, code + 2, sizeof(imm64));
        *out_mask = imm64;
        return true;
    }
    return false;
}
