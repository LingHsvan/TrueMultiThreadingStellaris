#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "../src/config.h"
#include "../src/hook.h"
#include "../src/opt_s7_interior.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

void check_cond(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("  [FAIL] %s\n", msg);
    }
}

static inline double now_ms() {
    static LARGE_INTEGER freq = []() {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return f;
    }();
    LARGE_INTEGER t{};
    QueryPerformanceCounter(&t);
    return static_cast<double>(t.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
}

// ============================================================================
// Test 1: CI-Safe Live PE64 Binary, .pdata Entry, 12B Prologue & Stolen-Byte Check
// ============================================================================

constexpr uint32_t kExpectedV462Timestamp = 0x6B12A621u;

static std::wstring discover_v462_exe_path() {
    wchar_t env_buf[MAX_PATH] = {};
    for (const wchar_t* ev : { L"STELLARIS_V462_EXE", L"STELLARIS_EXE" }) {
        const DWORD n = GetEnvironmentVariableW(ev, env_buf, MAX_PATH);
        if (n > 0u && n < MAX_PATH && GetFileAttributesW(env_buf) != INVALID_FILE_ATTRIBUTES) {
            return std::wstring(env_buf);
        }
    }
    const wchar_t* candidates[] = {
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
        L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    for (const wchar_t* p : candidates) {
        if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES) {
            return std::wstring(p);
        }
    }
    return {};
}

static const uint8_t* rva_to_file_ptr(
    const uint8_t*              base,
    size_t                      file_size,
    const IMAGE_SECTION_HEADER* secs,
    uint16_t                    num_secs,
    uint32_t                    rva,
    size_t                      need_len)
{
    for (uint16_t i = 0; i < num_secs; ++i) {
        const uint32_t va   = secs[i].VirtualAddress;
        const uint32_t span = (std::max)(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
        if (rva >= va && rva < va + span) {
            const uint32_t delta = rva - va;
            if (delta < secs[i].SizeOfRawData &&
                static_cast<size_t>(secs[i].PointerToRawData) + delta + need_len <= file_size)
            {
                return base + secs[i].PointerToRawData + delta;
            }
            return nullptr;
        }
    }
    return nullptr;
}

static void run_test_pe64_signatures() {
    std::printf("\n[Test 1] CI-Safe PE64 .pdata, 12B Prologue & Stolen-Byte Audit\n");

    const mts::S7InteriorVerifyEntry* table = nullptr;
    const size_t count = mts::get_s7_interior_verify_table(&table);
    check_cond(table != nullptr && count == 3u, "S7Interior verify table exposes exactly 3 hook sites");

    const std::wstring exe_path = discover_v462_exe_path();
    if (exe_path.empty()) {
        std::printf("  [SKIP] Local v4.6.2 stellaris.exe not present; skipping live PE64 cross-check.\n");
        return;
    }

    HANDLE hf = CreateFileW(exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [SKIP] Could not open stellaris.exe; skipping live PE64 cross-check.\n");
        return;
    }

    LARGE_INTEGER fsz{};
    GetFileSizeEx(hf, &fsz);
    const size_t file_size = static_cast<size_t>(fsz.QuadPart);
    HANDLE hmap = CreateFileMappingW(hf, nullptr, PAGE_READONLY, 0, 0, nullptr);
    const uint8_t* raw = hmap ? static_cast<const uint8_t*>(MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0)) : nullptr;

    if (raw != nullptr && file_size > 0x1000u) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw);
        const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE &&
            nt->FileHeader.TimeDateStamp != kExpectedV462Timestamp)
        {
            std::printf("  [SKIP] Local stellaris.exe TimeDateStamp=0x%08x != v4.6.2 (0x6b12a621).\n",
                        nt->FileHeader.TimeDateStamp);
        } else if (nt->Signature == IMAGE_NT_SIGNATURE) {
            check_cond(nt->FileHeader.TimeDateStamp == kExpectedV462Timestamp,
                       "stellaris.exe TimeDateStamp matches v4.6.2 (0x6b12a621)");

            const IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
            const uint16_t num_secs = nt->FileHeader.NumberOfSections;

            const auto& pdata_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            const uint8_t* pdata_raw = rva_to_file_ptr(raw, file_size, secs, num_secs, pdata_dir.VirtualAddress, pdata_dir.Size);
            check_cond(pdata_raw != nullptr, ".pdata exception directory mapped");

            auto has_pdata_entry = [&](uint32_t target_rva) -> bool {
                if (!pdata_raw) return false;
                for (uint32_t off = 0; off + 12u <= pdata_dir.Size; off += 12u) {
                    uint32_t begin_rva = 0;
                    std::memcpy(&begin_rva, pdata_raw + off, sizeof(uint32_t));
                    if (begin_rva == target_rva) {
                        return true;
                    }
                }
                return false;
            };

            for (size_t i = 0; i < count; ++i) {
                const auto& e = table[i];
                const uint8_t* code = rva_to_file_ptr(raw, file_size, secs, num_secs, e.rva, 32u);
                char msg[160] = {};

                std::snprintf(msg, sizeof(msg), "%s (0x%08x) mapped in .text", e.name, e.rva);
                check_cond(code != nullptr, msg);
                if (!code) continue;

                std::snprintf(msg, sizeof(msg), "%s (0x%08x) is an exact .pdata RUNTIME_FUNCTION entry", e.name, e.rva);
                check_cond(has_pdata_entry(e.rva), msg);

                std::snprintf(msg, sizeof(msg), "%s (0x%08x) 12-byte prologue matches binary", e.name, e.rva);
                check_cond(std::memcmp(code, e.expected_bytes, e.len) == 0, msg);

                size_t stolen = 0u;
                bool   bad_insn = false;
                while (stolen < 5u) {
                    const mts::DecodedInsn info = mts::decode_x64_insn(code + stolen, 32u - stolen);
                    if (!info.valid || info.len == 0u || info.is_short_br || info.is_ret) {
                        bad_insn = true;
                        break;
                    }
                    stolen += info.len;
                }
                std::snprintf(msg, sizeof(msg), "%s (0x%08x) stolen prologue (%zuB) has 0 short-br / 0 ret", e.name, e.rva, stolen);
                check_cond(!bad_insn && stolen >= 5u, msg);
            }

            // Verify internal helper targets also exist at valid .pdata or leaf .text boundaries
            const uint32_t helper_rvas[] = {
                mts::s7_interior_rva::kCanFleetEnterSystem,
                mts::s7_interior_rva::kCanFleetEnterUnexplored,
                mts::s7_interior_rva::kIsSystemUnexplored,
                mts::s7_interior_rva::kBypassCanBeUsedBy,
                mts::s7_interior_rva::kGetBranchOfficeOwner,
                mts::s7_interior_rva::kResolveOwnerIface,
                mts::s7_interior_rva::kIsPlanetUnderColonization,
                mts::s7_interior_rva::kPlanetHasCapitalBuilding,
                mts::s7_interior_rva::kBuildingHasPlanetCap,
                mts::s7_interior_rva::kBuildingGetPlanetCap,
                mts::s7_interior_rva::kPlanetCountBuilding,
                mts::s7_interior_rva::kPlanetCountQueuedInZone,
                mts::s7_interior_rva::kPlanetGetMaxZoneSlots,
            };
            for (uint32_t hrva : helper_rvas) {
                const uint8_t* hcode = rva_to_file_ptr(raw, file_size, secs, num_secs, hrva, 16u);
                char msg[128] = {};
                std::snprintf(msg, sizeof(msg), "Helper RVA 0x%08x backed by valid .text bytes", hrva);
                check_cond(hcode != nullptr && hcode[0] != 0xCCu, msg);
            }
        }
    }

    if (raw)  UnmapViewOfFile(raw);
    if (hmap) CloseHandle(hmap);
    CloseHandle(hf);
}

// ============================================================================
// Synthetic Galaxy & Exact Instruction-Faithful Vanilla 0x0060e050 Simulator
// ============================================================================

struct MockSystem {
    uint32_t              handle      = 0xFFFFFFFFu;
    bool                  can_enter   = true;
    bool                  unexplored  = false;
    std::vector<uint32_t> hyperlanes;
    std::vector<uint32_t> bypasses;
};

struct MockBypass {
    uint32_t              handle     = 0xFFFFFFFFu;
    uint32_t              sys_handle = 0xFFFFFFFFu;
    bool                  is_valid   = false;
    bool                  is_usable  = false;
    std::vector<uint32_t> connected;
};

struct MockGalaxy {
    uint32_t                   sys_pool_cap = 0u;
    uint32_t                   bp_pool_cap  = 0u;
    std::vector<MockSystem*>   sys_slots; // size sys_pool_cap (nullptr for sparse holes)
    std::vector<MockBypass*>   bp_slots;  // size bp_pool_cap
    MockSystem                 null_sys{};
    MockBypass                 null_bp{};
    std::vector<MockSystem>    owned_systems;
    std::vector<MockBypass>    owned_bypasses;
};

struct MockBfsAdapter {
    const MockGalaxy*           gal                     = nullptr;
    bool                        fleet_enters_unexplored = false;
    mutable uint64_t            unexplored_fn_calls     = 0u;
    mutable uint64_t            enter_sys_fn_calls      = 0u;

    void get_hyperlane_handles(const void* sys, const uint32_t** out_ptr, int32_t* out_cnt) const noexcept {
        const auto* s = static_cast<const MockSystem*>(sys);
        *out_ptr = s->hyperlanes.empty() ? nullptr : s->hyperlanes.data();
        *out_cnt = static_cast<int32_t>(s->hyperlanes.size());
    }

    void* resolve_system(uint32_t sys_h, uint32_t* out_slot) const noexcept {
        const uint32_t idx = sys_h & 0x00FFFFFFu;
        if (idx < gal->sys_pool_cap) {
            MockSystem* s = gal->sys_slots[idx];
            if (s != nullptr && s->handle == sys_h) {
                *out_slot = idx;
                return s;
            }
        }
        *out_slot = gal->sys_pool_cap;
        return const_cast<MockSystem*>(&gal->null_sys);
    }

    bool can_fleet_enter_system(const void* sys) const noexcept {
        ++enter_sys_fn_calls;
        return static_cast<const MockSystem*>(sys)->can_enter;
    }

    bool can_fleet_enter_unexplored() const noexcept {
        ++unexplored_fn_calls;
        return fleet_enters_unexplored;
    }

    bool is_system_unexplored(const void* sys) const noexcept {
        return static_cast<const MockSystem*>(sys)->unexplored;
    }

    void get_system_bypass_handles(const void* sys, const uint32_t** out_ptr, int32_t* out_cnt) const noexcept {
        const auto* s = static_cast<const MockSystem*>(sys);
        *out_ptr = s->bypasses.empty() ? nullptr : s->bypasses.data();
        *out_cnt = static_cast<int32_t>(s->bypasses.size());
    }

    const void* resolve_valid_usable_bypass(uint32_t bp_h) const noexcept {
        const uint32_t idx = bp_h & 0x00FFFFFFu;
        const MockBypass* bp = &gal->null_bp;
        if (idx < gal->bp_pool_cap && gal->bp_slots[idx] != nullptr && gal->bp_slots[idx]->handle == bp_h) {
            bp = gal->bp_slots[idx];
        }
        if (!bp->is_valid || !bp->is_usable) {
            return nullptr;
        }
        return bp;
    }

    void get_bypass_conn_handles(const void* bp, const uint32_t** out_ptr, int32_t* out_cnt) const noexcept {
        const auto* b = static_cast<const MockBypass*>(bp);
        *out_ptr = b->connected.empty() ? nullptr : b->connected.data();
        *out_cnt = static_cast<int32_t>(b->connected.size());
    }

    uint32_t get_bypass_system_handle(const void* bp) const noexcept {
        return static_cast<const MockBypass*>(bp)->sys_handle;
    }
};

// Exact instruction-by-instruction reference simulation of Vanilla `0x0060e050`:
//   - `open_vec` (`erase(begin())` pop, linear scan, unconditional `std::stable_sort`
//     on duplicate hit even when `new_hops >= old_hops`, or `upper_bound` + `rotate`)
//   - `visited_vec` (`push_back` on pop, linear scan on every edge, `cur.hops >= max_hops`
//     immediate loop `break`, and final `std::stable_sort` by `hops`).
static std::vector<mts::S7SystemHopEntry> simulate_vanilla_0x0060e050(
    const MockBfsAdapter& adapter,
    void*                 start_sys,
    int32_t               max_hops,
    uint64_t*             out_stable_sort_calls = nullptr)
{
    auto hop_less = [](const mts::S7SystemHopEntry& a, const mts::S7SystemHopEntry& b) {
        return a.hops < b.hops;
    };

    uint64_t sort_calls = 0u;
    std::vector<mts::S7SystemHopEntry> visited_vec;
    std::vector<mts::S7SystemHopEntry> open_vec;
    open_vec.push_back({ start_sys, 0, 0 });

    auto try_enqueue_neighbor = [&](void* dst_sys, int32_t cur_hops) {
        // 0x0060e440 / 0x0060e813: linear scan of visited_vec
        for (const auto& v : visited_vec) {
            if (v.sys == dst_sys) {
                return;
            }
        }
        // 0x0060e477 / 0x0060e84a: 0x0060cfc0(fleet, dst_sys)
        if (!adapter.can_fleet_enter_system(dst_sys)) {
            return;
        }
        // 0x0060e487..0x0060e49d / 0x0060e85a..0x0060e912:
        // !CanEnterUnexplored(fleet) && IsSystemUnexplored(country, dst_sys)
        if (!adapter.can_fleet_enter_unexplored() && adapter.is_system_unexplored(dst_sys)) {
            return;
        }

        // 0x0060e4a3 / 0x0060e918: BOTH hyperlane and bypass edges add +1 hop!
        const int32_t new_hops = cur_hops + 1;

        // 0x0060e4c0 / 0x0060e931: linear scan of open_vec
        for (size_t idx = 0; idx < open_vec.size(); ++idx) {
            if (open_vec[idx].sys == dst_sys) {
                // 0x0060e608..0x0060e62c / 0x0060ea78..0x0060ea9c:
                // updates hops if smaller, then UNCONDITIONALLY runs std::stable_sort!
                if (new_hops < open_vec[idx].hops) {
                    open_vec[idx].hops = new_hops;
                }
                std::stable_sort(open_vec.begin(), open_vec.end(), hop_less);
                ++sort_calls;
                return;
            }
        }

        // 0x0060e4e6..0x0060e66e / 0x0060e957..0x0060eade:
        // binary search std::upper_bound by hops, push_back, std::rotate into position
        const mts::S7SystemHopEntry item{ dst_sys, new_hops, 0 };
        const auto pos_it = std::upper_bound(open_vec.begin(), open_vec.end(), item, hop_less);
        const size_t ins_idx = static_cast<size_t>(pos_it - open_vec.begin());
        open_vec.push_back(item);
        std::rotate(open_vec.begin() + static_cast<std::ptrdiff_t>(ins_idx),
                    open_vec.end() - 1,
                    open_vec.end());
    };

    while (!open_vec.empty()) {
        // 0x0060e1c0..0x0060e207: pop front + O(Q) shift
        const mts::S7SystemHopEntry cur = open_vec.front();
        open_vec.erase(open_vec.begin());

        // 0x0060e20a..0x0060e3d5: push_back onto visited_vec
        visited_vec.push_back(cur);

        // 0x0060e3d5..0x0060e3d9: cmp r12d, max_hops; jge 0x14060eb21 (BREAK!)
        if (cur.hops >= max_hops) {
            break;
        }

        // Loop 1: Hyperlanes
        const uint32_t* hl_ptr = nullptr;
        int32_t         hl_cnt = 0;
        adapter.get_hyperlane_handles(cur.sys, &hl_ptr, &hl_cnt);
        for (int32_t i = 0; i < hl_cnt; ++i) {
            uint32_t dummy_slot = 0u;
            void* dst_sys = adapter.resolve_system(hl_ptr[i], &dummy_slot);
            try_enqueue_neighbor(dst_sys, cur.hops);
        }

        // Loop 2: Bypasses
        const uint32_t* bp_ptr = nullptr;
        int32_t         bp_cnt = 0;
        adapter.get_system_bypass_handles(cur.sys, &bp_ptr, &bp_cnt);
        for (int32_t i = 0; i < bp_cnt; ++i) {
            const void* bp_src = adapter.resolve_valid_usable_bypass(bp_ptr[i]);
            if (bp_src == nullptr) {
                continue;
            }
            const uint32_t* conn_ptr = nullptr;
            int32_t         conn_cnt = 0;
            adapter.get_bypass_conn_handles(bp_src, &conn_ptr, &conn_cnt);
            for (int32_t j = 0; j < conn_cnt; ++j) {
                const void* bp_dst = adapter.resolve_valid_usable_bypass(conn_ptr[j]);
                if (bp_dst == nullptr) {
                    continue;
                }
                uint32_t dummy_slot = 0u;
                void* dst_sys = adapter.resolve_system(adapter.get_bypass_system_handle(bp_dst), &dummy_slot);
                try_enqueue_neighbor(dst_sys, cur.hops);
            }
        }
    }

    // 0x0060eb27..0x0060eb3b: final std::stable_sort on visited_vec
    std::stable_sort(visited_vec.begin(), visited_vec.end(), hop_less);
    if (out_stable_sort_calls != nullptr) {
        *out_stable_sort_calls = sort_calls;
    }
    return visited_vec;
}

static bool results_bit_exact(
    const std::vector<mts::S7SystemHopEntry>& a,
    const std::vector<mts::S7SystemHopEntry>& b)
{
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].sys != b[i].sys || a[i].hops != b[i].hops) {
            return false;
        }
    }
    return true;
}

// Build a 1,000-active-star sparse-handle galaxy (slots up to 1,240) with:
//   - Ring + random chord hyperlanes + duplicate/self-loop/dangling hyperlane handles
//   - A 109-gateway full clique (`109 * 108 = 11,772` directed bypass edges!)
//   - A 320-node hyper-relay chain overlapping gateway systems (multi-bypass stars!)
//   - Unusable/invalid bypasses, restricted hostile stars, and unexplored stars.
static void build_1000star_109gateway_galaxy(MockGalaxy* g) {
    constexpr int kActiveStars = 1000;
    constexpr int kGatewayCnt  = 109;
    constexpr int kRelayCnt    = 320;

    g->null_sys.handle    = 0xFFFFFFFFu;
    g->null_sys.can_enter = false;
    g->null_bp.handle     = 0xFFFFFFFFu;
    g->null_bp.is_valid   = false;
    g->null_bp.is_usable  = false;

    g->owned_systems.resize(kActiveStars);
    g->sys_pool_cap = 1600u;
    g->sys_slots.assign(g->sys_pool_cap, nullptr);

    std::mt19937 rng(0x57B04621u);

    // Map active stars into sparse pool indices (leaving ~280 sparse holes!)
    std::vector<uint32_t> star_handles(kActiveStars);
    uint32_t cur_slot = 3u;
    for (int i = 0; i < kActiveStars; ++i) {
        if ((i % 5) == 2) {
            cur_slot += 2u; // sparse CEntityPool gap
        }
        const uint32_t gen_tag = (static_cast<uint32_t>((i % 7) + 1) << 24u);
        const uint32_t h = gen_tag | cur_slot;
        star_handles[i] = h;

        MockSystem& s = g->owned_systems[i];
        s.handle     = h;
        s.can_enter  = ((i % 17) != 11); // ~6% hostile/closed-border systems
        s.unexplored = ((i % 13) == 7);  // ~7.7% unexplored systems
        g->sys_slots[cur_slot] = &s;
        ++cur_slot;
    }

    // Hyperlanes: connected backbone + random chords + occasional dangling handle
    for (int i = 0; i < kActiveStars; ++i) {
        auto& hl = g->owned_systems[i].hyperlanes;
        hl.push_back(star_handles[(i + 1) % kActiveStars]);
        hl.push_back(star_handles[(i + kActiveStars - 1) % kActiveStars]);
        const int chord1 = static_cast<int>(rng() % kActiveStars);
        const int chord2 = static_cast<int>(rng() % kActiveStars);
        hl.push_back(star_handles[chord1]);
        hl.push_back(star_handles[chord2]);
        if ((i % 41) == 0) {
            // Dangling handle (wrong generation tag on valid slot -> resolves to null_sys!)
            hl.push_back(0x7F000000u | (star_handles[i] & 0x00FFFFFFu));
        }
    }

    // Bypasses: 109 usable gateways (full clique) + 10 unusable enemy gateways in same clique
    // + 320 hyper-relays along backbone (overlapping gateway systems!)
    const int total_gateways = kGatewayCnt + 10;
    const int total_bypasses = total_gateways + kRelayCnt;
    g->owned_bypasses.resize(total_bypasses);
    g->bp_pool_cap = 600u;
    g->bp_slots.assign(g->bp_pool_cap, nullptr);

    std::vector<uint32_t> gw_handles(total_gateways);
    for (int gi = 0; gi < total_gateways; ++gi) {
        const uint32_t slot = static_cast<uint32_t>(10 + gi);
        const uint32_t h    = (0x02u << 24u) | slot;
        gw_handles[gi]      = h;
        const int star_idx  = (gi * 8) % kActiveStars;

        MockBypass& bp = g->owned_bypasses[gi];
        bp.handle     = h;
        bp.sys_handle = star_handles[star_idx];
        bp.is_valid   = (gi != total_gateways - 1); // 1 invalid gateway
        bp.is_usable  = (gi < kGatewayCnt);         // 109 usable, 10 enemy/unusable
        g->bp_slots[slot] = &bp;
        g->owned_systems[star_idx].bypasses.push_back(h);
    }
    for (int gi = 0; gi < total_gateways; ++gi) {
        auto& conn = g->owned_bypasses[gi].connected;
        conn.reserve(total_gateways);
        for (int gj = 0; gj < total_gateways; ++gj) {
            if (gj != gi) {
                conn.push_back(gw_handles[gj]);
            }
        }
        if ((gi % 25) == 0) {
            // Add a dangling bypass handle with mismatched generation on slot 12
            conn.push_back((0x55u << 24u) | 12u);
        }
    }

    std::vector<uint32_t> relay_handles(kRelayCnt);
    for (int ri = 0; ri < kRelayCnt; ++ri) {
        const int      bi   = total_gateways + ri;
        const uint32_t slot = static_cast<uint32_t>(200 + ri);
        const uint32_t h    = (0x03u << 24u) | slot;
        relay_handles[ri]   = h;
        const int star_idx  = ri * 2; // overlaps every even gateway star!

        MockBypass& bp = g->owned_bypasses[bi];
        bp.handle     = h;
        bp.sys_handle = star_handles[star_idx];
        bp.is_valid   = true;
        bp.is_usable  = ((ri % 19) != 5);
        g->bp_slots[slot] = &bp;
        g->owned_systems[star_idx].bypasses.push_back(h);
    }
    for (int ri = 0; ri < kRelayCnt; ++ri) {
        auto& conn = g->owned_bypasses[total_gateways + ri].connected;
        if (ri > 0)             conn.push_back(relay_handles[ri - 1]);
        if (ri + 1 < kRelayCnt) conn.push_back(relay_handles[ri + 1]);
    }
}

static void run_test_s7i1_bfs_parity_and_perf() {
    std::printf("\n[Test 2] S7I1 109-Gateway Clique Parity, max_hops Early-Break & Generation Wrap\n");

    MockGalaxy gal{};
    build_1000star_109gateway_galaxy(&gal);

    mts::S7BfsScratch scratch{};

    // 2A: Full 109-gateway clique parity & benchmark (science ship vs construction ship)
    for (int mode = 0; mode < 2; ++mode) {
        const bool can_unexplored = (mode == 1);
        MockBfsAdapter van_adapter{ &gal, can_unexplored, 0u, 0u };
        MockBfsAdapter opt_adapter{ &gal, can_unexplored, 0u, 0u };

        MockSystem* start_sys  = &gal.owned_systems[0]; // gateway + relay hub star
        const uint32_t st_slot = start_sys->handle & 0x00FFFFFFu;

        uint64_t van_sorts = 0u;
        const double t0 = now_ms();
        const auto van_res = simulate_vanilla_0x0060e050(van_adapter, start_sys, 1000, &van_sorts);
        const double van_ms = now_ms() - t0;

        const double t1 = now_ms();
        mts::s7_run_reachable_systems_bfs(
            scratch, gal.sys_pool_cap, gal.bp_pool_cap, 1000, start_sys, st_slot, opt_adapter);
        const double opt_ms = now_ms() - t1;

        std::printf(
            "  [Info] mode(unexplored=%d): reachable=%zu | vanilla=%.3f ms (stable_sorts=%llu, unexp_calls=%llu) "
            "vs S7I1=%.4f ms (clique_skips=%llu, unexp_calls=%llu)\n",
            mode,
            scratch.result.size(),
            van_ms,
            static_cast<unsigned long long>(van_sorts),
            static_cast<unsigned long long>(van_adapter.unexplored_fn_calls),
            opt_ms,
            static_cast<unsigned long long>(scratch.last_clique_skips),
            static_cast<unsigned long long>(opt_adapter.unexplored_fn_calls));

        check_cond(van_sorts > 4000u, "109-gateway + relay map triggers >4,000 redundant stable_sorts in Vanilla");
        check_cond(scratch.last_clique_skips > 9000u, "S7I1 skips >9,000 duplicate clique destination bypass checks in O(1)");
        check_cond(opt_adapter.unexplored_fn_calls <= 1u, "S7I1 evaluates can_fleet_enter_unexplored at most once per BFS");
        check_cond(results_bit_exact(scratch.result, van_res),
                   "S7I1 output matches Vanilla 0x0060e050 100% element-for-element (sys_ptr, hops)");
    }

    // 2B: Exhaustive max_hops boundary & jge early-break quirk parity + null_sys start
    const int32_t hop_caps[] = { -5, -1, 0, 1, 2, 3, 4, 5, 8, 15, 1000 };
    const int     anchors[]  = { 0, 1, 7, 16, 111, 503, 999 };
    int           cap_mismatches = 0;
    for (int anchor : anchors) {
        MockSystem* s = &gal.owned_systems[anchor];
        const uint32_t slot = s->handle & 0x00FFFFFFu;
        for (int32_t cap : hop_caps) {
            MockBfsAdapter a_van{ &gal, (anchor & 1) != 0, 0u, 0u };
            MockBfsAdapter a_opt{ &gal, (anchor & 1) != 0, 0u, 0u };
            const auto van_res = simulate_vanilla_0x0060e050(a_van, s, cap, nullptr);
            mts::s7_run_reachable_systems_bfs(scratch, gal.sys_pool_cap, gal.bp_pool_cap, cap, s, slot, a_opt);
            if (!results_bit_exact(scratch.result, van_res)) {
                ++cap_mismatches;
            }
        }
    }
    check_cond(cap_mismatches == 0, "All 77 (anchor x max_hops) boundary & jge early-break cases match 100%");

    // Start on g_NullGalacticObject (`slot == sys_pool_cap`)
    {
        MockBfsAdapter a_van{ &gal, false, 0u, 0u };
        MockBfsAdapter a_opt{ &gal, false, 0u, 0u };
        const auto van_null = simulate_vanilla_0x0060e050(a_van, &gal.null_sys, 1000, nullptr);
        mts::s7_run_reachable_systems_bfs(
            scratch, gal.sys_pool_cap, gal.bp_pool_cap, 1000, &gal.null_sys, gal.sys_pool_cap, a_opt);
        check_cond(results_bit_exact(scratch.result, van_null) && scratch.result.size() == 1u,
                   "g_NullGalacticObject start_sys returns exact 1-element [(null_sys, 0)]");
    }

    // 2C: 32-bit generation counter wrap-around (`0xFFFFFFFE -> 0xFFFFFFFF -> 0 -> 1`)
    scratch.cur_gen = 0xFFFFFFFEu;
    int wrap_mismatches = 0;
    for (int step = 0; step < 5; ++step) {
        MockSystem* s = &gal.owned_systems[step * 8];
        const uint32_t slot = s->handle & 0x00FFFFFFu;
        MockBfsAdapter a_van{ &gal, true, 0u, 0u };
        MockBfsAdapter a_opt{ &gal, true, 0u, 0u };
        const auto van_res = simulate_vanilla_0x0060e050(a_van, s, 6, nullptr);
        mts::s7_run_reachable_systems_bfs(scratch, gal.sys_pool_cap, gal.bp_pool_cap, 6, s, slot, a_opt);
        if (!results_bit_exact(scratch.result, van_res)) {
            ++wrap_mismatches;
        }
    }
    check_cond(wrap_mismatches == 0 && scratch.cur_gen == 4u,
               "uint32_t generation wrap-around resets cleanly with 0 stale stamps");
}

// ============================================================================
// Test 3: S7I2 CanBuildOnPlanet Precheck Soundness & Module Lifecycle / JSON
// ============================================================================

struct MockBtype {
    bool    valid          = true;
    uint8_t flags          = mts::s7_interior_rva::kBldgFlagCanDirectBuild;
    int32_t owner_cat      = 0;
    bool    has_planet_cap = false;
    int32_t planet_cap     = 1;
    bool    tech_and_allow = true;
};

struct MockCountry {
    uint32_t handle          = 1u;
    uint32_t overlord_handle = 0xFFFFFFFFu;
};

struct MockZoneSlot {
    bool    valid     = true;
    int32_t cur_built = 0;
    int32_t cur_queue = 0;
    int32_t max_slots = 3;
};

struct MockPlanet {
    uint32_t                  owner_handle        = 1u;
    const MockCountry*        branch_office_owner = nullptr;
    bool                      under_colonization  = false;
    bool                      has_capital         = true;
    int32_t                   existing_count_of_b = 0;
    std::vector<MockZoneSlot> zones;
};

struct MockExistingBldg {
    bool             valid = false;
    const MockBtype* type  = nullptr;
};

struct MockCanBuildAdapter {
    bool is_btype_valid(const void* b) const noexcept {
        return static_cast<const MockBtype*>(b)->valid;
    }
    uint8_t get_btype_flags(const void* b) const noexcept {
        return static_cast<const MockBtype*>(b)->flags;
    }
    int32_t get_btype_owner_cat(const void* b) const noexcept {
        return static_cast<const MockBtype*>(b)->owner_cat;
    }
    const void* get_existing_bldg_type(const void* eb) const noexcept {
        return static_cast<const MockExistingBldg*>(eb)->type;
    }
    bool is_existing_bldg_valid(const void* eb) const noexcept {
        return static_cast<const MockExistingBldg*>(eb)->valid;
    }
    bool is_zone_slot_valid(const void* z) const noexcept {
        return static_cast<const MockZoneSlot*>(z)->valid;
    }
    uint32_t get_country_handle(const void* c) const noexcept {
        return static_cast<const MockCountry*>(c)->handle;
    }
    const void* get_branch_office_owner(const void* p) const noexcept {
        return static_cast<const MockPlanet*>(p)->branch_office_owner;
    }
    uint32_t get_planet_owner_handle(const void* p) const noexcept {
        return static_cast<const MockPlanet*>(p)->owner_handle;
    }

    const std::vector<MockCountry>* countries = nullptr;
    uint32_t get_country_overlord_handle_by_id(uint32_t ch) const noexcept {
        if (countries) {
            for (const auto& c : *countries) {
                if (c.handle == ch) return c.overlord_handle;
            }
        }
        return 0xFFFFFFFFu;
    }
    bool is_planet_under_colonization(const void* p) const noexcept {
        return static_cast<const MockPlanet*>(p)->under_colonization;
    }
    bool zone_slot_has_free_regular_capacity(const void*, const void* z, const void*, uint32_t) const noexcept {
        const auto* zs = static_cast<const MockZoneSlot*>(z);
        return (zs->cur_built + zs->cur_queue) < zs->max_slots;
    }
    bool planet_has_any_free_regular_zone_slot(const void* p, const void*, uint32_t) const noexcept {
        const auto* pl = static_cast<const MockPlanet*>(p);
        for (const auto& zs : pl->zones) {
            if (zs.valid && (zs.cur_built + zs.cur_queue) < zs.max_slots) {
                return true;
            }
        }
        return false;
    }
    bool planet_has_capital_building(const void* p) const noexcept {
        return static_cast<const MockPlanet*>(p)->has_capital;
    }
    bool btype_has_planet_cap(const void* b, const void*) const noexcept {
        return static_cast<const MockBtype*>(b)->has_planet_cap;
    }
    int32_t btype_get_planet_cap(const void*, const void* b) const noexcept {
        return static_cast<const MockBtype*>(b)->planet_cap;
    }
    int32_t planet_count_building(const void* p, const void*, uint32_t) const noexcept {
        return static_cast<const MockPlanet*>(p)->existing_count_of_b;
    }
};

// Reference full Vanilla `0x004a83b0` boolean evaluator (`out_tooltip == nullptr`)
static bool simulate_vanilla_0x004a83b0_headless(
    const MockBtype&        bt,
    const MockCountry&      country,
    const MockPlanet&       planet,
    const MockZoneSlot*     zone,
    const MockExistingBldg* existing_bldg,
    bool                    is_upgrade,
    const MockCanBuildAdapter& adapter)
{
    if (!bt.valid) return false;
    if (bt.owner_cat == 1 && planet.branch_office_owner != &country) return false;
    if (bt.owner_cat == 0 && planet.owner_handle != country.handle) return false;
    if (bt.owner_cat == 2 && adapter.get_country_overlord_handle_by_id(planet.owner_handle) != country.handle) return false;
    if (!is_upgrade && ((bt.flags & mts::s7_interior_rva::kBldgFlagCanDirectBuild) == 0u)) return false;
    if (!bt.tech_and_allow) return false;
    if (is_upgrade) {
        if (existing_bldg && existing_bldg->type == &bt) return false;
    }
    if (planet.under_colonization) return false;
    if (!is_upgrade && ((bt.flags & mts::s7_interior_rva::kBldgFlagIsCapital) != 0u) && planet.has_capital) return false;
    if (bt.has_planet_cap && planet.existing_count_of_b >= bt.planet_cap) return false;
    if (!is_upgrade) {
        const bool zone_valid   = (zone != nullptr) && zone->valid;
        const bool has_existing = (existing_bldg != nullptr) && existing_bldg->valid;
        if (!zone_valid && bt.owner_cat != 1) {
            if (!has_existing && bt.owner_cat == 0) {
                if (!adapter.planet_has_any_free_regular_zone_slot(&planet, &country, country.handle)) return false;
            }
        } else if (zone_valid && !has_existing && bt.owner_cat == 0) {
            if (!adapter.zone_slot_has_free_regular_capacity(&planet, zone, &country, country.handle)) return false;
        }
    }
    return true;
}

static void run_test_s7i2_can_build_precheck() {
    std::printf("\n[Test 3] S7I2 CanBuildOnPlanet Precheck Truth-Table & Lifecycle/JSON\n");

    std::vector<MockCountry> countries(3);
    countries[0] = { 10u, 0xFFFFFFFFu }; // AI empire
    countries[1] = { 20u, 10u };         // Subject of country 0
    countries[2] = { 30u, 0xFFFFFFFFu }; // Independent MegaCorp

    MockCanBuildAdapter adapter{};
    adapter.countries = &countries;

    std::mt19937 rng(0x4A83B099u);
    int false_rejections = 0;
    int fast_rejects     = 0;
    int passes_to_orig   = 0;

    for (int iter = 0; iter < 4000; ++iter) {
        MockBtype bt{};
        bt.valid          = ((rng() % 16) != 0);
        bt.flags          = static_cast<uint8_t>(((rng() % 3) != 0 ? 0x40u : 0x00u) | ((rng() % 5) == 0 ? 0x01u : 0x00u));
        bt.owner_cat      = static_cast<int32_t>(rng() % 3);
        bt.has_planet_cap = ((rng() % 2) == 0);
        bt.planet_cap     = static_cast<int32_t>(1 + (rng() % 3));
        bt.tech_and_allow = ((rng() % 4) != 0);

        const MockCountry& c = countries[rng() % countries.size()];

        MockPlanet pl{};
        pl.owner_handle        = countries[rng() % countries.size()].handle;
        pl.branch_office_owner = ((rng() % 4) == 0) ? &countries[rng() % countries.size()] : nullptr;
        pl.under_colonization  = ((rng() % 8) == 0);
        pl.has_capital         = ((rng() % 4) != 0);
        pl.existing_count_of_b = static_cast<int32_t>(rng() % 4);

        const int nz = static_cast<int>(rng() % 4);
        pl.zones.resize(nz);
        for (int zi = 0; zi < nz; ++zi) {
            pl.zones[zi].valid     = ((rng() % 6) != 0);
            pl.zones[zi].max_slots = 3;
            pl.zones[zi].cur_built = static_cast<int32_t>(rng() % 4);
            pl.zones[zi].cur_queue = static_cast<int32_t>(rng() % 2);
        }

        MockZoneSlot     arg_zone{ ((rng() % 3) == 0), static_cast<int32_t>(rng() % 4), static_cast<int32_t>(rng() % 2), 3 };
        const MockZoneSlot* zone_ptr = ((rng() % 2) == 0) ? &arg_zone : nullptr;

        MockExistingBldg eb{ ((rng() % 4) == 0), ((rng() % 3) == 0) ? &bt : nullptr };
        const bool is_upgrade = ((rng() % 4) == 0);

        const auto verdict = mts::s7_eval_can_build_precheck(
            &bt, &c, &pl, zone_ptr, &eb, is_upgrade, adapter);
        const bool ref_ok = simulate_vanilla_0x004a83b0_headless(
            bt, c, pl, zone_ptr, &eb, is_upgrade, adapter);

        if (verdict != mts::S7CanBuildPrecheckVerdict::PassToOriginal) {
            ++fast_rejects;
            if (ref_ok) {
                ++false_rejections; // Soundness violation: precheck rejected a buildable item!
            }
        } else {
            ++passes_to_orig;
        }
    }

    std::printf("  [Info] 4,000 randomized CanBuild scenarios: fast_rejects=%d, pass_to_orig=%d, false_rejections=%d\n",
                fast_rejects, passes_to_orig, false_rejections);
    check_cond(false_rejections == 0, "0 false rejections across 4,000 randomized CanBuildOnPlanet combinations");
    check_cond(fast_rejects > 2500 && passes_to_orig > 200, "Both fast-reject and pass-through branches thoroughly exercised");

    // Verify env parser & disabled lifecycle + JSON output
    check_cond(mts::parse_s7_interior_verify_limit(nullptr) == 0u, "parse_s7_interior_verify_limit(nullptr) == 0");
    check_cond(mts::parse_s7_interior_verify_limit(L"0") == 0u, "parse_s7_interior_verify_limit('0') == 0");
    check_cond(mts::parse_s7_interior_verify_limit(L"false") == 0u, "parse_s7_interior_verify_limit('false') == 0");
    check_cond(mts::parse_s7_interior_verify_limit(L"1") == 512u, "parse_s7_interior_verify_limit('1') == 512");
    check_cond(mts::parse_s7_interior_verify_limit(L"2048") == 2048u, "parse_s7_interior_verify_limit('2048') == 2048");
    check_cond(mts::parse_s7_interior_verify_limit(L"all") == UINT64_MAX, "parse_s7_interior_verify_limit('all') == UINT64_MAX");

    SetEnvironmentVariableW(L"MTS_OPT_S7_INTERIOR", L"0");
    mts::MtContext dummy_ctx{};
    const mts::OptModuleResult off_res = mts::init_opt_s7_interior(dummy_ctx);
    check_cond(!off_res.enabled && !off_res.installed && off_res.hooks_failed == 0u,
               "init_opt_s7_interior cleanly honors MTS_OPT_S7_INTERIOR=0");

    char json_buf[2048] = {};
    size_t json_pos = 0u;
    mts::append_opt_s7_interior_json(json_buf, sizeof(json_buf), &json_pos);
    check_cond(std::strstr(json_buf, "\"enabled\": false") != nullptr,
               "append_opt_s7_interior_json emits valid disabled JSON");
    mts::shutdown_opt_s7_interior(false);

    // Default-enabled check (with exe_base == 0 clean abort)
    SetEnvironmentVariableW(L"MTS_OPT_S7_INTERIOR", nullptr);
    const mts::OptModuleResult zero_base_res = mts::init_opt_s7_interior(dummy_ctx);
    check_cond(zero_base_res.enabled && !zero_base_res.installed && zero_base_res.hooks_failed == 1u,
               "MTS_OPT_S7_INTERIOR defaults to true and safely aborts when exe_base == 0");
    json_pos = 0u;
    json_buf[0] = '\0';
    mts::append_opt_s7_interior_json(json_buf, sizeof(json_buf), &json_pos);
    check_cond(std::strstr(json_buf, "\"verify_mismatches\": 0") != nullptr,
               "append_opt_s7_interior_json emits full telemetry schema");
    mts::shutdown_opt_s7_interior(false);
}

// ============================================================================
// Test 4: 16-Thread Concurrent Worker Stress Test (109-Gateway BFS + Precheck)
// ============================================================================

static void run_test_16thread_concurrent_stress() {
    std::printf("\n[Test 4] 16-Thread Concurrent CAICountry Worker Stress Test\n");

    MockGalaxy gal{};
    build_1000star_109gateway_galaxy(&gal);

    // Precompute exact Vanilla reference results for 16 distinct queries
    struct GoldenQuery {
        MockSystem*                           start_sys;
        uint32_t                              start_slot;
        int32_t                               max_hops;
        bool                                  can_unexplored;
        std::vector<mts::S7SystemHopEntry>    expected;
    };
    std::vector<GoldenQuery> golden(16);
    for (int q = 0; q < 16; ++q) {
        MockSystem* s = &gal.owned_systems[(q * 61) % gal.owned_systems.size()];
        const int32_t cap = (q % 4 == 0) ? 3 : ((q % 4 == 1) ? 7 : 1000);
        const bool unexp = ((q & 1) != 0);
        MockBfsAdapter ref_ad{ &gal, unexp, 0u, 0u };
        golden[q] = {
            s,
            s->handle & 0x00FFFFFFu,
            cap,
            unexp,
            simulate_vanilla_0x0060e050(ref_ad, s, cap, nullptr)
        };
    }

    constexpr int kThreads = 16;
    constexpr int kItersPerThread = 200;
    std::atomic<int> mismatch_cnt{ 0 };

    const double t0 = now_ms();
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int tid = 0; tid < kThreads; ++tid) {
        workers.emplace_back([&, tid]() {
            mts::S7BfsScratch tls_scratch{};
            for (int it = 0; it < kItersPerThread; ++it) {
                const GoldenQuery& gq = golden[(tid + it) & 15];
                MockBfsAdapter ad{ &gal, gq.can_unexplored, 0u, 0u };
                mts::s7_run_reachable_systems_bfs(
                    tls_scratch,
                    gal.sys_pool_cap,
                    gal.bp_pool_cap,
                    gq.max_hops,
                    gq.start_sys,
                    gq.start_slot,
                    ad);
                if (!results_bit_exact(tls_scratch.result, gq.expected)) {
                    mismatch_cnt.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& th : workers) {
        th.join();
    }
    const double elapsed_ms = now_ms() - t0;

    std::printf("  [Info] 16 threads x %d 1000-star/109-gateway BFS queries (%d total) completed in %.2f ms (mismatches=%d)\n",
                kItersPerThread, kThreads * kItersPerThread, elapsed_ms, mismatch_cnt.load());
    check_cond(mismatch_cnt.load() == 0, "16-thread concurrent BFS stress completed with 0 mismatches");
}

// ============================================================================
// Test 5: Live Detour + Raw Struct-Offset + Shadow-Verifier Integration Test
// ============================================================================

namespace live_mock {

static bool __fastcall vfn_ret_true(const void*) noexcept { return true; }
static bool __fastcall vfn_ret_false(const void*) noexcept { return false; }

static uint32_t g_owner_iface_handle = 0x01000001u;
static void __fastcall vfn_get_owner_h(void*, uint32_t* out_h) noexcept { *out_h = g_owner_iface_handle; }

alignas(8) static uintptr_t g_vtbl_valid[16] = {
    0, reinterpret_cast<uintptr_t>(&vfn_ret_true)
};
alignas(8) static uintptr_t g_vtbl_invalid[16] = {
    0, reinterpret_cast<uintptr_t>(&vfn_ret_false)
};
alignas(8) static uintptr_t g_vtbl_owner_iface[16] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, reinterpret_cast<uintptr_t>(&vfn_get_owner_h)
};
static uintptr_t* g_owner_iface_obj = g_vtbl_owner_iface;

struct PoolSlot16 {
    uint64_t meta = 0;
    void*    ptr  = nullptr;
};

static uintptr_t g_mock_base = 0;

static void* __fastcall mock_pdx_malloc(size_t n) { return std::malloc(n ? n : 1u); }
static void  __fastcall mock_pdx_free(void* p) { std::free(p); }
static bool  __fastcall mock_can_enter_sys(const void*, const void* sys) {
    // Allow all live systems whose low index != 3
    const uint32_t h = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(sys) + 0x08u);
    return h != 0xFFFFFFFFu && ((h & 0xFFu) != 3u);
}
static bool  __fastcall mock_can_unexplored(const void*) { return false; }
static bool  __fastcall mock_is_unexplored(const void*, const void* sys) {
    const uint32_t h = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(sys) + 0x08u);
    return (h & 0xFFu) == 4u;
}
static bool  __fastcall mock_bp_usable(const void*, const void*) { return true; }

static const void* __fastcall mock_get_branch_owner(const void*) {
    return *reinterpret_cast<const void* const*>(g_mock_base + mts::s7_interior_rva::kNullCountryPtr);
}
static void* __fastcall mock_resolve_owner_iface(uint64_t) { return &g_owner_iface_obj; }
static bool g_mock_colonizing = false;
static bool __fastcall mock_is_colonizing(const void*) { return g_mock_colonizing; }
static bool __fastcall mock_has_capital(const void*, bool) { return true; }
static bool __fastcall mock_has_p_cap(const void*, const void*) { return false; }
static int32_t __fastcall mock_get_p_cap(const void*, const void*) { return 1; }
static int32_t __fastcall mock_cnt_bldg(const void*, const void*, bool, uint32_t, bool) { return 0; }
static int32_t g_mock_queued_in_zone = 0;
static int32_t g_mock_max_zone_slots = 3;
static int32_t __fastcall mock_cnt_queued_zone(const void*, const void*, int32_t, int32_t, uint32_t) {
    return g_mock_queued_in_zone;
}
static int32_t __fastcall mock_get_max_zone_slots(const void*, const void*, int32_t, const void*) {
    return g_mock_max_zone_slots;
}

// Mock original 0x0060e050 returning exact expected BFS result for our 5-star + 3-gateway test graph:
// Star 0 -> hyperlane Star 1 (hop 1), Star 3 (blocked), Star 4 (unexplored);
// Star 0 -> Gateway 0 -> {Gateway 1 (Star 2, hop 1), Gateway 2 (Star 1, duplicate hop 1)}.
// Expected order: [(Star 0, 0), (Star 1, 1), (Star 2, 1)].
static void* g_expected_stars[3] = {};

static mts::S7PdxSystemHopArray* __fastcall mock_orig_0x0060e050(
    mts::S7PdxSystemHopArray* out_arr,
    void*,
    uint32_t)
{
    auto* buf = static_cast<mts::S7SystemHopEntry*>(mock_pdx_malloc(3u * sizeof(mts::S7SystemHopEntry)));
    buf[0] = { g_expected_stars[0], 0, 0 };
    buf[1] = { g_expected_stars[1], 1, 0 };
    buf[2] = { g_expected_stars[2], 1, 0 };
    out_arr->vtable   = reinterpret_cast<void*>(g_mock_base + mts::s7_interior_rva::kPdxSystemHopArrVtable);
    out_arr->data     = buf;
    out_arr->capacity = 3;
    out_arr->size     = 3;
    return out_arr;
}

static uint64_t g_orig_can_build_calls = 0u;
static bool __fastcall mock_orig_0x004a83b0(
    const void* btype,
    const void* country,
    const void*,
    const void*,
    const void*,
    bool,
    bool        is_upgrade,
    void*       out_tooltip)
{
    ++g_orig_can_build_calls;
    if (out_tooltip != nullptr) {
        *static_cast<int32_t*>(out_tooltip) = 777;
        return false;
    }
    const auto* bb = static_cast<const uint8_t*>(btype);
    const uint8_t flags = *reinterpret_cast<const uint8_t*>(bb + mts::s7_interior_rva::kBldgTypeFlagsOff);
    const int32_t cat   = *reinterpret_cast<const int32_t*>(bb + mts::s7_interior_rva::kBldgTypeOwnerCatOff);
    const uint32_t ch   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(country) + mts::s7_interior_rva::kCountryHandleOff);
    if (!is_upgrade && ((flags & 0x40u) == 0u)) return false;
    if (cat == 0 && g_owner_iface_handle != ch) return false;
    if (cat != 0) return false;
    if (g_mock_colonizing) return false;
    if (!is_upgrade && ((flags & 0x01u) != 0u)) return false;
    // Zone slot capacity: test zone has cur_built == 3 when full, 1 when open
    if ((3 + g_mock_queued_in_zone) >= g_mock_max_zone_slots) return false;
    return true;
}

static uint64_t g_orig_ai_eval_calls = 0u;
static void __fastcall mock_orig_0x00c68500(void*, const void*) {
    ++g_orig_ai_eval_calls;
}

static void write_abs_jmp(uint8_t* dst, void* target_fn) {
    dst[0] = 0xFFu;
    dst[1] = 0x25u;
    std::memset(dst + 2, 0, 4u);
    const uintptr_t addr = reinterpret_cast<uintptr_t>(target_fn);
    std::memcpy(dst + 6, &addr, sizeof(addr));
}

static void write_prologue_and_jmp(
    uint8_t*       dst,
    const uint8_t* sig12,
    uint8_t        pop1,
    uint8_t        pop2,
    void*          target_fn)
{
    std::memcpy(dst, sig12, 12u);
    dst[12] = pop1;
    dst[13] = pop2;
    write_abs_jmp(dst + 14, target_fn);
}

    static void write_rel_jmp(uint8_t* src, uint8_t* dst) {
        src[0] = 0xE9u;
        const int32_t rel = static_cast<int32_t>(dst - (src + 5));
        std::memcpy(src + 1, &rel, sizeof(rel));
    }
} // namespace live_mock

static void run_test_live_detour_and_shadow_verifier() {
    std::printf("\n[Test 5] End-to-End Live x64 Detours, Pool Offsets & VERIFY=all Integration\n");

    constexpr size_t kImageSize = 0x03600000u; // 54 MB synthetic v4.6.2 address space
    uint8_t* img = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kImageSize, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    check_cond(img != nullptr, "Allocated synthetic 54 MB RWX PE image");
    if (!img) return;

    live_mock::g_mock_base = reinterpret_cast<uintptr_t>(img);

    const mts::S7InteriorVerifyEntry* table = nullptr;
    mts::get_s7_interior_verify_table(&table);

    // Populate exact 12B prologues + clean stack restore + abs jmp to mock_orig_*
    // 0x0060e050 pushes rbp (55), rbx (53) -> pop rbx (5B), pop rbp (5D)
    live_mock::write_prologue_and_jmp(
        img + mts::s7_interior_rva::kGetReachableSystems,
        table[0].expected_bytes, 0x5Bu, 0x5Du,
        reinterpret_cast<void*>(&live_mock::mock_orig_0x0060e050));

    // 0x004a83b0 pushes rbp (55), rsi (56) -> pop rsi (5E), pop rbp (5D)
    live_mock::write_prologue_and_jmp(
        img + mts::s7_interior_rva::kCanBuildOnPlanet,
        table[1].expected_bytes, 0x5Eu, 0x5Du,
        reinterpret_cast<void*>(&live_mock::mock_orig_0x004a83b0));

    // 0x00c68500 pushes rbp (55), rbx (53) -> pop rbx (5B), pop rbp (5D)
    live_mock::write_prologue_and_jmp(
        img + mts::s7_interior_rva::kAiEvalPlanetBuildings,
        table[2].expected_bytes, 0x5Bu, 0x5Du,
        reinterpret_cast<void*>(&live_mock::mock_orig_0x00c68500));

    // Populate helper stubs
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kCanFleetEnterSystem,       reinterpret_cast<void*>(&live_mock::mock_can_enter_sys));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kCanFleetEnterUnexplored,   reinterpret_cast<void*>(&live_mock::mock_can_unexplored));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kIsSystemUnexplored,        reinterpret_cast<void*>(&live_mock::mock_is_unexplored));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kBypassCanBeUsedBy,         reinterpret_cast<void*>(&live_mock::mock_bp_usable));
    // kPdxFree (0x021ecddc) and kPdxMalloc (0x021ecde4) are 8 bytes apart (5B E9 thunks in binary)
    live_mock::write_abs_jmp(img + 0x021ecda0u, reinterpret_cast<void*>(&live_mock::mock_pdx_free));
    live_mock::write_abs_jmp(img + 0x021ecdb0u, reinterpret_cast<void*>(&live_mock::mock_pdx_malloc));
    live_mock::write_rel_jmp(img + mts::s7_interior_rva::kPdxFree,   img + 0x021ecda0u);
    live_mock::write_rel_jmp(img + mts::s7_interior_rva::kPdxMalloc, img + 0x021ecdb0u);
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kGetBranchOfficeOwner,      reinterpret_cast<void*>(&live_mock::mock_get_branch_owner));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kResolveOwnerIface,         reinterpret_cast<void*>(&live_mock::mock_resolve_owner_iface));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kIsPlanetUnderColonization, reinterpret_cast<void*>(&live_mock::mock_is_colonizing));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kPlanetHasCapitalBuilding,  reinterpret_cast<void*>(&live_mock::mock_has_capital));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kBuildingHasPlanetCap,      reinterpret_cast<void*>(&live_mock::mock_has_p_cap));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kBuildingGetPlanetCap,      reinterpret_cast<void*>(&live_mock::mock_get_p_cap));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kPlanetCountBuilding,       reinterpret_cast<void*>(&live_mock::mock_cnt_bldg));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kPlanetCountQueuedInZone,   reinterpret_cast<void*>(&live_mock::mock_cnt_queued_zone));
    live_mock::write_abs_jmp(img + mts::s7_interior_rva::kPlanetGetMaxZoneSlots,     reinterpret_cast<void*>(&live_mock::mock_get_max_zone_slots));

    FlushInstructionCache(GetCurrentProcess(), img, kImageSize);

    // Build mock entity pools & structs at exact audited byte offsets
    std::vector<std::vector<uint8_t>> gal_objs(5, std::vector<uint8_t>(0x1400, 0));
    std::vector<uint8_t>              null_gal_obj(0x1400, 0);
    *reinterpret_cast<uint32_t*>(null_gal_obj.data() + 0x08u) = 0xFFFFFFFFu;

    std::vector<live_mock::PoolSlot16> gal_slots(8);
    for (uint32_t i = 0; i < 5u; ++i) {
        const uint32_t h = (0x01u << 24u) | i;
        *reinterpret_cast<uintptr_t*>(gal_objs[i].data())         = reinterpret_cast<uintptr_t>(live_mock::g_vtbl_valid);
        *reinterpret_cast<uint32_t*>(gal_objs[i].data() + 0x08u)  = h;
        gal_slots[i].ptr = gal_objs[i].data();
    }
    live_mock::g_expected_stars[0] = gal_objs[0].data();
    live_mock::g_expected_stars[1] = gal_objs[1].data();
    live_mock::g_expected_stars[2] = gal_objs[2].data();

    // Star 0 hyperlanes: Star 1 (allowed), Star 3 (blocked), Star 4 (unexplored)
    uint32_t s0_hl[3] = { 0x01000001u, 0x01000003u, 0x01000004u };
    *reinterpret_cast<uint32_t**>(gal_objs[0].data() + 0x1320u) = s0_hl;
    *reinterpret_cast<int32_t*>(gal_objs[0].data() + 0x132cu)   = 3;

    // 3 Gateways in a clique on Star 0, Star 2, and Star 1
    std::vector<std::vector<uint8_t>> bps(3, std::vector<uint8_t>(0x100, 0));
    std::vector<uint8_t>              null_bp(0x100, 0);
    *reinterpret_cast<uintptr_t*>(null_bp.data())        = reinterpret_cast<uintptr_t>(live_mock::g_vtbl_invalid);
    *reinterpret_cast<uint32_t*>(null_bp.data() + 0x08u) = 0xFFFFFFFFu;

    const uint32_t bp_sys[3] = { 0x01000000u, 0x01000002u, 0x01000001u };
    uint32_t bp_conn[3][2]   = {
        { 0x01000001u, 0x01000002u },
        { 0x01000000u, 0x01000002u },
        { 0x01000000u, 0x01000001u },
    };
    std::vector<live_mock::PoolSlot16> bp_slots(4);
    for (uint32_t i = 0; i < 3u; ++i) {
        const uint32_t h = (0x01u << 24u) | i;
        *reinterpret_cast<uintptr_t*>(bps[i].data())         = reinterpret_cast<uintptr_t>(live_mock::g_vtbl_valid);
        *reinterpret_cast<uint32_t*>(bps[i].data() + 0x08u)  = h;
        *reinterpret_cast<uint32_t**>(bps[i].data() + 0x40u) = bp_conn[i];
        *reinterpret_cast<int32_t*>(bps[i].data() + 0x4cu)   = 2;
        *reinterpret_cast<uint32_t*>(bps[i].data() + 0x78u)  = bp_sys[i];
        bp_slots[i].ptr = bps[i].data();
    }
    uint32_t s0_bp[1] = { 0x01000000u };
    uint32_t s2_bp[1] = { 0x01000001u };
    uint32_t s1_bp[1] = { 0x01000002u };
    *reinterpret_cast<uint32_t**>(gal_objs[0].data() + 0x670u) = s0_bp;
    *reinterpret_cast<int32_t*>(gal_objs[0].data() + 0x67cu)   = 1;
    *reinterpret_cast<uint32_t**>(gal_objs[2].data() + 0x670u) = s2_bp;
    *reinterpret_cast<int32_t*>(gal_objs[2].data() + 0x67cu)   = 1;
    *reinterpret_cast<uint32_t**>(gal_objs[1].data() + 0x670u) = s1_bp;
    *reinterpret_cast<int32_t*>(gal_objs[1].data() + 0x67cu)   = 1;

    // Country & Fleet
    std::vector<uint8_t> country(0x3000, 0);
    std::vector<uint8_t> null_country(0x3000, 0);
    const uint32_t country_h = 0x01000001u;
    live_mock::g_owner_iface_handle = country_h;
    *reinterpret_cast<uint32_t*>(country.data() + 0x20u)   = country_h;
    *reinterpret_cast<uint32_t*>(country.data() + 0x2af0u) = 0xFFFFFFFFu;
    uint8_t bp_usable_arr[4] = { 1, 1, 1, 0 };
    *reinterpret_cast<uint8_t**>(country.data() + 0x1d0u)  = bp_usable_arr;
    *reinterpret_cast<uint32_t*>(country.data() + 0x1dcu)  = 4u;
    *reinterpret_cast<uint32_t*>(null_country.data() + 0x20u)   = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(null_country.data() + 0x2af0u) = 0xFFFFFFFFu;

    std::vector<live_mock::PoolSlot16> country_slots(4);
    country_slots[1].ptr = country.data();

    std::vector<uint8_t> fleet(0x800, 0);
    *reinterpret_cast<uint32_t*>(fleet.data() + 0x448u) = country_h;
    *reinterpret_cast<uint32_t*>(fleet.data() + 0x5a8u) = 0x01000000u; // Star 0
    *reinterpret_cast<int32_t*>(fleet.data() + 0x690u)  = 0;

    // District / ZoneLink / ZoneSlot / Planet / BuildingTypes for S7I2a & S7I2b
    std::vector<uint8_t> zslot(0x200, 0), null_zslot(0x200, 0);
    *reinterpret_cast<uintptr_t*>(zslot.data())          = reinterpret_cast<uintptr_t>(live_mock::g_vtbl_valid);
    *reinterpret_cast<uint32_t*>(zslot.data() + 0x08u)   = 0x01000000u;
    *reinterpret_cast<int32_t*>(zslot.data() + 0x1b4u)   = 3; // 3 built == max_slots (FULL!)
    *reinterpret_cast<uintptr_t*>(null_zslot.data())     = reinterpret_cast<uintptr_t>(live_mock::g_vtbl_invalid);
    std::vector<live_mock::PoolSlot16> zslot_slots(2);
    zslot_slots[0].ptr = zslot.data();

    std::vector<uint8_t> zlink(0x40, 0), null_zlink(0x40, 0);
    *reinterpret_cast<uint32_t*>(zlink.data() + 0x10u) = 0x01000000u; // handle @ +0x10
    *reinterpret_cast<uint32_t*>(zlink.data() + 0x20u) = 0x01000000u; // slot handle @ +0x20
    std::vector<live_mock::PoolSlot16> zlink_slots(2);
    zlink_slots[0].ptr = zlink.data();

    std::vector<uint8_t> dist(0x60, 0), null_dist(0x60, 0);
    uint32_t zlink_h_arr[1] = { 0x01000000u };
    *reinterpret_cast<uint32_t*>(dist.data() + 0x08u)  = 0x01000000u;
    *reinterpret_cast<uint32_t**>(dist.data() + 0x30u) = zlink_h_arr;
    *reinterpret_cast<int32_t*>(dist.data() + 0x3cu)   = 1;
    std::vector<live_mock::PoolSlot16> dist_slots(2);
    dist_slots[0].ptr = dist.data();

    std::vector<uint8_t> planet(0x1200, 0);
    uint32_t dist_h_arr[1] = { 0x01000000u };
    *reinterpret_cast<uint32_t**>(planet.data() + 0x88u)  = dist_h_arr;
    *reinterpret_cast<int32_t*>(planet.data() + 0x94u)    = 1;

    std::vector<uint8_t> null_bldg(0x40, 0);
    *reinterpret_cast<uintptr_t*>(null_bldg.data()) = reinterpret_cast<uintptr_t>(live_mock::g_vtbl_invalid);

    std::vector<uint8_t> bt_reg(0x1b00, 0), bt_tier2(0x1b00, 0), bt_corp(0x1b00, 0);
    *reinterpret_cast<uintptr_t*>(bt_reg.data())          = reinterpret_cast<uintptr_t>(live_mock::g_vtbl_valid);
    *reinterpret_cast<int32_t*>(bt_reg.data() + 0x1a68u)  = 0;
    *reinterpret_cast<uint8_t*>(bt_reg.data() + 0x1a78u)  = 0x40u;

    *reinterpret_cast<uintptr_t*>(bt_tier2.data())        = reinterpret_cast<uintptr_t>(live_mock::g_vtbl_valid);
    *reinterpret_cast<int32_t*>(bt_tier2.data() + 0x1a68u)= 0;
    *reinterpret_cast<uint8_t*>(bt_tier2.data() + 0x1a78u)= 0x00u; // non-direct-buildable

    *reinterpret_cast<uintptr_t*>(bt_corp.data())         = reinterpret_cast<uintptr_t>(live_mock::g_vtbl_valid);
    *reinterpret_cast<int32_t*>(bt_corp.data() + 0x1a68u) = 1;     // branch office
    *reinterpret_cast<uint8_t*>(bt_corp.data() + 0x1a78u) = 0x40u;

    // Bind CEntityPool headers & globals inside synthetic image
    auto make_pool = [](std::vector<uint8_t>& pool_mem, std::vector<live_mock::PoolSlot16>& slots) {
        pool_mem.assign(0x40, 0);
        *reinterpret_cast<void**>(pool_mem.data() + 0x18u)   = slots.data();
        *reinterpret_cast<uint32_t*>(pool_mem.data() + 0x20u)= static_cast<uint32_t>(slots.size());
    };
    std::vector<uint8_t> gal_pool, bp_pool, c_pool, d_pool, zl_pool, zs_pool;
    make_pool(gal_pool, gal_slots);
    make_pool(bp_pool,  bp_slots);
    make_pool(c_pool,   country_slots);
    make_pool(d_pool,   dist_slots);
    make_pool(zl_pool,  zlink_slots);
    make_pool(zs_pool,  zslot_slots);

    *reinterpret_cast<int32_t*>(img + mts::s7_interior_rva::kStationBuildDistMaxGlobal) = 1000;
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kGalObjPoolPtr)               = gal_pool.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kNullGalObjPtr)               = null_gal_obj.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kBypassPoolPtr)               = bp_pool.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kNullBypassPtr)               = null_bp.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kCountryPoolPtr)              = c_pool.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kNullCountryPtr)              = null_country.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kDistrictPoolPtr)             = d_pool.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kNullDistrictPtr)             = null_dist.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kZoneLinkPoolPtr)             = zl_pool.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kNullZoneLinkPtr)             = null_zlink.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kZoneSlotPoolPtr)             = zs_pool.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kNullZoneSlotPtr)             = null_zslot.data();
    *reinterpret_cast<void**>(img + mts::s7_interior_rva::kNullBuildingPtr)             = null_bldg.data();

    // Initialize hook engine & install all 3 detours with MTS_S7_INTERIOR_VERIFY=all
    check_cond(mts::hook_engine_init(live_mock::g_mock_base), "hook_engine_init near synthetic image succeeded");
    SetEnvironmentVariableW(L"MTS_OPT_S7_INTERIOR", L"1");
    SetEnvironmentVariableW(L"MTS_S7_INTERIOR_VERIFY", L"all");

    mts::MtContext ctx{};
    ctx.exe_base = live_mock::g_mock_base;
    const mts::OptModuleResult mod_res = mts::init_opt_s7_interior(ctx);
    check_cond(mod_res.enabled && mod_res.installed && mod_res.hooks_ok == 3u && mod_res.hooks_failed == 0u,
               "init_opt_s7_interior installed all 3 live detours (S7I1, S7I2a, S7I2b)");

    // 1. Call patched 0x0060e050 (S7I1) with shadow verification active
    using FnBfs = mts::S7PdxSystemHopArray* (__fastcall*)(mts::S7PdxSystemHopArray*, void*, uint32_t);
    const auto fn_bfs = reinterpret_cast<FnBfs>(img + mts::s7_interior_rva::kGetReachableSystems);
    mts::S7PdxSystemHopArray bfs_out{};
    fn_bfs(&bfs_out, fleet.data(), 0u);
    check_cond(bfs_out.size == 3 &&
               bfs_out.data != nullptr &&
               bfs_out.data[0].sys == gal_objs[0].data() && bfs_out.data[0].hops == 0 &&
               bfs_out.data[1].sys == gal_objs[1].data() && bfs_out.data[1].hops == 1 &&
               bfs_out.data[2].sys == gal_objs[2].data() && bfs_out.data[2].hops == 1,
               "Patched 0x0060e050 returns exact 3-system reachable CPdxArray with VERIFY=all");
    live_mock::mock_pdx_free(bfs_out.data);

    // 2. Call patched 0x004a83b0 (S7I2a): headless fast-rejects + tooltip passthrough
    using FnCb = bool (__fastcall*)(const void*, const void*, const void*, const void*, const void*, bool, bool, void*);
    const auto fn_cb = reinterpret_cast<FnCb>(img + mts::s7_interior_rva::kCanBuildOnPlanet);
    check_cond(!fn_cb(bt_tier2.data(), country.data(), planet.data(), null_zslot.data(), null_bldg.data(), false, false, nullptr),
               "Patched 0x004a83b0 fast-rejects non-direct-buildable building");
    check_cond(!fn_cb(bt_corp.data(), country.data(), planet.data(), null_zslot.data(), null_bldg.data(), false, false, nullptr),
               "Patched 0x004a83b0 fast-rejects corporate branch-office building on own colony");
    check_cond(!fn_cb(bt_reg.data(), country.data(), planet.data(), null_zslot.data(), null_bldg.data(), false, false, nullptr),
               "Patched 0x004a83b0 fast-rejects regular building on full-slot colony");

    int32_t ui_tooltip_sink = 0;
    check_cond(!fn_cb(bt_reg.data(), country.data(), planet.data(), null_zslot.data(), null_bldg.data(), false, false, &ui_tooltip_sink) &&
               ui_tooltip_sink == 777,
               "Patched 0x004a83b0 forwards non-null out_tooltip directly to vanilla untouched");

    // 3. Call patched 0x00c68500 (S7I2b): full-slot own colony & colonizing colony fast-skip
    using FnEval = void (__fastcall*)(void*, const void*);
    const auto fn_eval = reinterpret_cast<FnEval>(img + mts::s7_interior_rva::kAiEvalPlanetBuildings);
    const void* bt_ptrs[3] = { bt_reg.data(), bt_tier2.data(), bt_corp.data() };
    struct FakePdxPtrArr { void* vt; const void* const* data; int32_t cap; int32_t sz; };
    FakePdxPtrArr bt_arr{ nullptr, bt_ptrs, 3, 3 };
    std::vector<uint8_t> ai_ctx(0x40, 0);
    *reinterpret_cast<FakePdxPtrArr**>(ai_ctx.data() + 0x10u) = &bt_arr;
    *reinterpret_cast<void**>(ai_ctx.data() + 0x18u)          = country.data();

    const uint64_t prev_eval_orig = live_mock::g_orig_ai_eval_calls;
    fn_eval(ai_ctx.data(), planet.data()); // full slots -> skipped (verified against orig_0x004a83b0 == false!)
    live_mock::g_mock_colonizing = true;
    fn_eval(ai_ctx.data(), planet.data()); // colonizing -> skipped (verified!)
    live_mock::g_mock_colonizing = false;
    check_cond(live_mock::g_orig_ai_eval_calls == prev_eval_orig,
               "Patched 0x00c68500 skips full-slot and colonizing colonies completely");

    // Open 1 free slot (`max_slots = 4 > cur_built = 3`) -> must forward to orig_0x00c68500!
    live_mock::g_mock_max_zone_slots = 4;
    fn_eval(ai_ctx.data(), planet.data());
    check_cond(live_mock::g_orig_ai_eval_calls == prev_eval_orig + 1u,
               "Patched 0x00c68500 runs orig_0x00c68500 when >= 1 regular zone slot is available");

    const mts::S7InteriorStatsSnapshot stats = mts::get_opt_s7_interior_stats();
    std::printf("  [Info] Live detour stats: bfs_fast=%llu, verify_checks=%llu, verify_mismatches=%llu, "
                "full_skips=%llu, col_skips=%llu\n",
                static_cast<unsigned long long>(stats.bfs_fast_calls),
                static_cast<unsigned long long>(stats.verify_checks),
                static_cast<unsigned long long>(stats.verify_mismatches),
                static_cast<unsigned long long>(stats.colony_eval_full_slots_skips),
                static_cast<unsigned long long>(stats.colony_eval_colonizing_skips));

    check_cond(stats.bfs_fast_calls == 1u &&
               stats.can_build_tooltip_passthrough == 1u &&
               stats.colony_eval_full_slots_skips == 1u &&
               stats.colony_eval_colonizing_skips == 1u &&
               stats.colony_eval_active_runs == 1u,
               "Telemetry counters record exact S7I1 / S7I2a / S7I2b events");
    check_cond(stats.verify_checks == 6u && stats.verify_mismatches == 0u,
               "MTS_S7_INTERIOR_VERIFY=all verified all 6 fast-path decisions with 0 mismatches");

    mts::mts_uninstall_all_detours();
    mts::shutdown_opt_s7_interior(false);
    SetEnvironmentVariableW(L"MTS_S7_INTERIOR_VERIFY", nullptr);
    VirtualFree(img, 0u, MEM_RELEASE);
}

} // namespace

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("=== Stage 7B (opt_s7_interior) Unit & PE64 Verification Suite ===\n");
    run_test_pe64_signatures();
    run_test_s7i1_bfs_parity_and_perf();
    run_test_s7i2_can_build_precheck();
    run_test_16thread_concurrent_stress();
    run_test_live_detour_and_shadow_verifier();

    std::printf("\n=== Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
