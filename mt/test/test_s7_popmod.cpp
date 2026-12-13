#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "hook.h"
#include "opt_s7_popmod.h"

#include <atomic>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", msg);
    }
}

// ============================================================================
// 1. Verify Table, Forbidden-RVA Isolation & CI-Safe Live PE64 Audit
// ============================================================================
void test_verify_table_and_live_pe64() {
    const mts::S7PopModVerifyEntry* entries = nullptr;
    const size_t n = mts::get_s7_popmod_verify_table(&entries);
    check(n == 3u && entries != nullptr, "verify_table has 3 exclusive Stage 7D entries");

    constexpr uint32_t kAllowedRvas[] = {
        0x002d87c0u, 0x002d8ff0u, 0x006ebed0u, 0x00740700u, 0x00f42cb0u
    };
    constexpr uint32_t kForbiddenRvas[] = {
        0x0033d380u, 0x002d26e0u, 0x002d2decu, 0x002d4040u, 0x002d4bc0u,
        0x002ca070u, 0x002ca29cu, 0x002c9bf0u, 0x002c9e30u, 0x002d7f60u,
        0x002d86d0u, 0x004966d9u, 0x00492290u, 0x007cb990u, 0x00ed7760u
    };

    for (size_t i = 0; i < n; ++i) {
        check(entries[i].name != nullptr && entries[i].expected_bytes != nullptr && entries[i].len == 12u,
              "verify_table entry well-formed 12B signature");

        bool in_allowed = false;
        for (uint32_t a : kAllowedRvas) {
            if (entries[i].rva == a) in_allowed = true;
        }
        check(in_allowed, "verify_table RVA strictly within exclusive Stage 7D pool");

        bool hits_forbidden = false;
        for (uint32_t f : kForbiddenRvas) {
            if (entries[i].rva < f + 14u && f < entries[i].rva + 14u) {
                hits_forbidden = true;
            }
        }
        check(!hits_forbidden, "verify_table RVA has zero byte-range overlap with forbidden RVAs");

        for (size_t j = i + 1; j < n; ++j) {
            check(entries[i].rva != entries[j].rva, "verify_table unique RVAs");
        }
    }

    // Locate local Stellaris v4.6.2 binary (graceful [SKIP] on CI machines without local game)
    wchar_t env_exe[MAX_PATH] = {};
    const wchar_t* candidates[3] = {
        nullptr,
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe"
    };
    if (GetEnvironmentVariableW(L"STELLARIS_V462_EXE", env_exe, MAX_PATH) > 0) {
        candidates[0] = env_exe;
    }

    HANDLE hf = INVALID_HANDLE_VALUE;
    for (const wchar_t* path : candidates) {
        if (!path) continue;
        hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf != INVALID_HANDLE_VALUE) break;
    }

    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("[SKIP] Local Stellaris v4.6.2 binary not present; skipping live PE64 cross-check.\n");
        return;
    }

    uint8_t hdr[4096] = {};
    DWORD rd = 0;
    if (ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
        const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE &&
            nt->Signature == IMAGE_NT_SIGNATURE &&
            nt->FileHeader.TimeDateStamp == 0x6B12A621u)
        {
            const IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
            const WORD nsec = nt->FileHeader.NumberOfSections;
            const uint64_t ib = nt->OptionalHeader.ImageBase;

            auto read_rva = [&](uint32_t rva, void* out_buf, size_t len) -> bool {
                for (WORD s = 0; s < nsec; ++s) {
                    const uint32_t va = secs[s].VirtualAddress;
                    const uint32_t sz = secs[s].SizeOfRawData;
                    if (rva >= va && rva + len <= va + sz) {
                        LARGE_INTEGER pos{};
                        pos.QuadPart = secs[s].PointerToRawData + (rva - va);
                        DWORD nr = 0;
                        return SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
                               ReadFile(hf, out_buf, static_cast<DWORD>(len), &nr, nullptr) &&
                               nr == len;
                    }
                }
                return false;
            };

            // Load .pdata directory to verify every hooked RVA is a valid RUNTIME_FUNCTION BeginAddress
            const auto& exc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            std::vector<uint8_t> pdata_raw(exc_dir.Size);
            const bool pdata_loaded = exc_dir.Size >= 12u && read_rva(exc_dir.VirtualAddress, pdata_raw.data(), pdata_raw.size());
            check(pdata_loaded, "PE64 .pdata exception directory loaded");

            auto has_pdata_begin = [&](uint32_t target_rva) -> bool {
                for (size_t off = 0; off + 12u <= pdata_raw.size(); off += 12u) {
                    uint32_t begin_rva = 0;
                    std::memcpy(&begin_rva, pdata_raw.data() + off, sizeof(uint32_t));
                    if (begin_rva == target_rva) return true;
                }
                return false;
            };

            for (size_t i = 0; i < n; ++i) {
                uint8_t actual[32] = {};
                const bool ok_bytes =
                    read_rva(entries[i].rva, actual, entries[i].len) &&
                    std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0;
                check(ok_bytes, entries[i].name);
                check(has_pdata_begin(entries[i].rva), "PE64 .pdata BeginAddress matches detour RVA");

                uint32_t stolen = 0;
                bool dec_ok = true;
                while (stolen < 5u) {
                    const mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen, entries[i].len - stolen);
                    if (!d.valid || d.is_short_br || d.is_ret) {
                        dec_ok = false;
                        break;
                    }
                    stolen += d.len;
                }
                check(dec_ok && stolen >= 5u, "PE64 stolen prologue bytes branch-free >= 5B");
            }

            // Verify outer 0x006ebec0 16-byte prologue enclosing S7D3 (0x006ebed0)
            constexpr uint8_t kOuter6ebec0[16] = {
                0x48, 0x89, 0x6c, 0x24, 0x18, 0x56, 0x57, 0x41,
                0x56, 0x48, 0x83, 0xec, 0x40, 0x48, 0x8b, 0xf1
            };
            uint8_t actual_outer[16] = {};
            check(read_rva(mts::s7_popmod_rva::kModNodeAddChildEntry, actual_outer, sizeof(actual_outer)) &&
                  std::memcmp(actual_outer, kOuter6ebec0, sizeof(kOuter6ebec0)) == 0,
                  "PE64 outer 0x006ebec0 16-byte prologue verified");

            // Verify pooled CModifier .rdata vtable slots 10 (+0x50) and 11 (+0x58)
            uint64_t slot10_va = 0;
            uint64_t slot11_va = 0;
            check(read_rva(mts::s7_popmod_rva::kVtablePooledMod + 10u * 8u, &slot10_va, 8u) &&
                  slot10_va == ib + mts::s7_popmod_rva::kPooledModAddRef,
                  "PE64 CModifier vtable[10] == 0x002d7de0 (PooledModAddRef)");
            check(read_rva(mts::s7_popmod_rva::kVtablePooledMod + 11u * 8u, &slot11_va, 8u) &&
                  slot11_va == ib + mts::s7_popmod_rva::kPooledModRelease,
                  "PE64 CModifier vtable[11] == 0x002d7e00 (PooledModRelease)");
        }
    }
    CloseHandle(hf);
}

// ============================================================================
// 2. AVX2 256B Aligned Zeroing & Exact Vector ID Equality Tests
// ============================================================================
void test_avx2_zero_and_ids_equal() {
    const bool hw_avx2 = mts::s7_popmod_cpu_supports_avx2();

    alignas(64) uint8_t arena[384];
    for (int mode = 0; mode < 2; ++mode) {
        const bool use_avx2 = (mode == 1) && hw_avx2;
        std::memset(arena, 0xA5, sizeof(arena));
        mts::s7_zero_block_256(arena + 64u, use_avx2);

        bool canaries_ok = true;
        bool body_zero   = true;
        for (size_t i = 0; i < 64u; ++i) {
            if (arena[i] != 0xA5u || arena[320u + i] != 0xA5u) canaries_ok = false;
        }
        for (size_t i = 0; i < 256u; ++i) {
            if (arena[64u + i] != 0x00u) body_zero = false;
        }
        check(canaries_ok && body_zero, "s7_zero_block_256 exact 256B clear without canary overrun");
    }

    const int32_t kLengths[] = { 0, 1, 3, 7, 8, 9, 15, 16, 31, 32, 64, 155, 192 };
    for (int32_t len : kLengths) {
        std::vector<int32_t> a(static_cast<size_t>(len > 0 ? len : 1));
        std::vector<int32_t> b(static_cast<size_t>(len > 0 ? len : 1));
        for (int32_t i = 0; i < len; ++i) {
            a[static_cast<size_t>(i)] = (i * 37) ^ 0x13579BDF;
            b[static_cast<size_t>(i)] = a[static_cast<size_t>(i)];
        }
        check(mts::s7_ids_equal_exact(a.data(), b.data(), len, false),   "s7_ids_equal_exact scalar equal");
        check(mts::s7_ids_equal_exact(a.data(), b.data(), len, hw_avx2), "s7_ids_equal_exact avx2 equal");

        bool all_flips_caught = true;
        for (int32_t pos = 0; pos < len; ++pos) {
            b[static_cast<size_t>(pos)] ^= 1;
            if (mts::s7_ids_equal_exact(a.data(), b.data(), len, false) ||
                mts::s7_ids_equal_exact(a.data(), b.data(), len, hw_avx2))
            {
                all_flips_caught = false;
            }
            b[static_cast<size_t>(pos)] ^= 1;
        }
        check(all_flips_caught, "s7_ids_equal_exact catches 1-bit flip at every index");
    }
}

// ============================================================================
// 3. Category-Mask Cache In-Place Mutation Immunity & Dirty Mask Algebra
// ============================================================================
void test_cat_mask_cache_and_dirty_algebra() {
    mts::s7_reset_thread_cat_mask_cache();
    const bool hw_avx2 = mts::s7_popmod_cpu_supports_avx2();

    constexpr size_t kNumDefs = 256u;
    std::vector<uint8_t> defs(kNumDefs * mts::s7_popmod_rva::kModDefStride, 0u);
    for (size_t id = 0; id < kNumDefs; ++id) {
        const uint32_t cat = (id == 0u) ? 0u : static_cast<uint32_t>(1u << (id % 31u));
        *reinterpret_cast<uint32_t*>(
            defs.data() + id * mts::s7_popmod_rva::kModDefStride + mts::s7_popmod_rva::kModDefCatOff) = cat;
    }

    uint64_t dummy_src_node = 0x1122334455667788ULL;
    std::vector<int32_t> ids(140);
    for (int32_t i = 0; i < 140; ++i) {
        ids[static_cast<size_t>(i)] = (i % 12) + 1; // bits 1..12
    }

    const uint32_t expected_initial = mts::s7_scan_mod_cat_mask_vanilla(ids.data(), 140, defs.data());
    bool hit = true;
    const uint32_t m1 = mts::s7_lookup_or_compute_cat_mask(
        &dummy_src_node, ids.data(), 140, defs.data(), hw_avx2, &hit);
    check(m1 == expected_initial && !hit, "cat_mask_cache cold miss matches vanilla scan");

    const uint32_t m2 = mts::s7_lookup_or_compute_cat_mask(
        &dummy_src_node, ids.data(), 140, defs.data(), hw_avx2, &hit);
    check(m2 == expected_initial && hit, "cat_mask_cache warm hit on identical array");

    // Mutate a SINGLE interior element ids[97] IN-PLACE (keeping src_node, ids.data(), count,
    // ids[0], and ids[139] 100% unchanged!) -> must NOT return stale cached mask!
    ids[97] = 25; // adds bit 25!
    const uint32_t expected_mutated = mts::s7_scan_mod_cat_mask_vanilla(ids.data(), 140, defs.data());
    check(expected_mutated != expected_initial, "mutated interior ID changes expected OR mask");

    const uint32_t m3 = mts::s7_lookup_or_compute_cat_mask(
        &dummy_src_node, ids.data(), 140, defs.data(), hw_avx2, &hit);
    check(m3 == expected_mutated && !hit, "cat_mask_cache detects interior in-place mutation without stale hit");

    const uint32_t m4 = mts::s7_lookup_or_compute_cat_mask(
        &dummy_src_node, ids.data(), 140, defs.data(), hw_avx2, &hit);
    check(m4 == expected_mutated && hit, "cat_mask_cache warms updated snapshot after in-place mutation");

    // Oversize array (> 192 IDs) fallback check
    std::vector<int32_t> big_ids(230, 19);
    big_ids[229] = 29;
    const uint32_t m_big = mts::s7_lookup_or_compute_cat_mask(
        &dummy_src_node, big_ids.data(), 230, defs.data(), hw_avx2, &hit);
    check(m_big == mts::s7_scan_mod_cat_mask_vanilla(big_ids.data(), 230, defs.data()) && !hit,
          "cat_mask_cache oversize (>192) clean fallback parity");

    // Exhaustive dirty-mask algebra test against 0x006ebf76..0x006ebf9b
    const uint32_t kSamples[] = { 0u, 1u, 0x00020000u, 0x05050505u, 0xAAAAAAAAu, 0x7FFFFFFFu, 0xFFFFFFFFu };
    bool algebra_ok = true;
    for (uint32_t dst_c : kSamples) {
        for (uint32_t src_c : kSamples) {
            for (uint32_t inc_m : kSamples) {
                const uint32_t got = mts::s7_combine_dirty_cat_mask(dst_c, src_c, inc_m);
                const uint32_t ref = dst_c & src_c & inc_m;
                if (got != ref) algebra_ok = false;
            }
        }
    }
    check(algebra_ok, "s7_combine_dirty_cat_mask matches exact 0x006ebf76 truth table");
}

// ============================================================================
// 4. Synthetic CModifier / Freelist / Label / Bug #1 Foreign-Vtable Harness
// ============================================================================
struct MockLabel {
    void**            vtable;
    volatile long     refcount;
    uint32_t          tag;
    uint8_t           pad[44];
};
static_assert(sizeof(MockLabel) == 64, "MockLabel is 64 bytes");

std::atomic<uint32_t> g_mock_aligned_allocs{0};
std::atomic<uint32_t> g_mock_aligned_frees{0};
std::atomic<uint32_t> g_mock_label_str_releases{0};
std::atomic<uint32_t> g_mock_foreign_label_addrefs{0};
std::atomic<uint32_t> g_mock_foreign_label_releases{0};
std::atomic<uint32_t> g_mock_foreign_mod_clones{0};
std::atomic<uint32_t> g_mock_foreign_mod_releases{0};

void* __fastcall mock_aligned_malloc(size_t sz, size_t al) {
    g_mock_aligned_allocs.fetch_add(1u, std::memory_order_relaxed);
    return _aligned_malloc(sz, al);
}

void __fastcall mock_aligned_delete(void* ptr, size_t /*sz*/, size_t /*al*/) {
    if (ptr) {
        g_mock_aligned_frees.fetch_add(1u, std::memory_order_relaxed);
        _aligned_free(ptr);
    }
}

void __fastcall mock_vfn_ret0(void* /*obj*/) {}
void* __fastcall mock_vfn_ret_self(void* obj) { return obj; }

void* __fastcall mock_label_addref(void* obj) {
    auto* lbl = static_cast<MockLabel*>(obj);
    _InterlockedIncrement(&lbl->refcount);
    return obj;
}

void __fastcall mock_label_rel_simple64(void* obj) {
    auto* lbl = static_cast<MockLabel*>(obj);
    if (_InterlockedExchangeAdd(&lbl->refcount, -1L) == 1L) {
        mock_aligned_delete(lbl, 64u, 64u);
    }
}

void __fastcall mock_label_rel_str(void* obj) {
    auto* lbl = static_cast<MockLabel*>(obj);
    g_mock_label_str_releases.fetch_add(1u, std::memory_order_relaxed);
    if (_InterlockedExchangeAdd(&lbl->refcount, -1L) == 1L) {
        mock_aligned_delete(lbl, 64u, 64u);
    }
}

void* __fastcall mock_foreign_label_addref(void* obj) {
    g_mock_foreign_label_addrefs.fetch_add(1u, std::memory_order_relaxed);
    auto* lbl = static_cast<MockLabel*>(obj);
    _InterlockedIncrement(&lbl->refcount);
    return obj;
}

void __fastcall mock_foreign_label_release(void* obj) {
    g_mock_foreign_label_releases.fetch_add(1u, std::memory_order_relaxed);
    auto* lbl = static_cast<MockLabel*>(obj);
    if (_InterlockedExchangeAdd(&lbl->refcount, -1L) == 1L) {
        mock_aligned_delete(lbl, 64u, 64u);
    }
}

void __fastcall mock_reserve_ids(void* arr_ptr, int32_t need_cap) {
    auto* arr = static_cast<uint8_t*>(arr_ptr);
    const int32_t cur_cap = *reinterpret_cast<const int32_t*>(arr + 0x10u);
    if (need_cap <= cur_cap) return;
    const int32_t new_cap = (need_cap < cur_cap * 2) ? (cur_cap * 2) : need_cap;
    auto* new_buf = static_cast<int32_t*>(std::malloc(static_cast<size_t>(new_cap) * sizeof(int32_t)));
    const int32_t cur_sz = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    const int32_t* old_buf = *reinterpret_cast<const int32_t* const*>(arr + 0x08u);
    if (cur_sz > 0 && old_buf) {
        std::memcpy(new_buf, old_buf, static_cast<size_t>(cur_sz) * sizeof(int32_t));
    }
    if (old_buf && reinterpret_cast<const uint8_t*>(old_buf) != (arr + 0x18u)) {
        std::free(const_cast<int32_t*>(old_buf));
    }
    *reinterpret_cast<int32_t**>(arr + 0x08u) = new_buf;
    *reinterpret_cast<int32_t*>(arr + 0x10u)  = new_cap;
}

void __fastcall mock_reserve_vals(void* arr_ptr, int32_t need_cap) {
    auto* arr = static_cast<uint8_t*>(arr_ptr);
    const int32_t cur_cap = *reinterpret_cast<const int32_t*>(arr + 0x10u);
    if (need_cap <= cur_cap) return;
    const int32_t new_cap = (need_cap < cur_cap * 2) ? (cur_cap * 2) : need_cap;
    auto* new_buf = static_cast<mts::S7ModEntry16*>(
        std::malloc(static_cast<size_t>(new_cap) * sizeof(mts::S7ModEntry16)));
    const int32_t cur_sz = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    const auto* old_buf = *reinterpret_cast<const mts::S7ModEntry16* const*>(arr + 0x08u);
    if (cur_sz > 0 && old_buf) {
        std::memcpy(new_buf, old_buf, static_cast<size_t>(cur_sz) * sizeof(mts::S7ModEntry16));
    }
    if (old_buf && reinterpret_cast<const uint8_t*>(old_buf) != (arr + 0x18u)) {
        std::free(const_cast<mts::S7ModEntry16*>(old_buf));
    }
    *reinterpret_cast<mts::S7ModEntry16**>(arr + 0x08u) = new_buf;
    *reinterpret_cast<int32_t*>(arr + 0x10u)            = new_cap;
}

void __fastcall mock_reserve_children(void* arr_ptr, int32_t need_cap) {
    auto* arr = static_cast<uint8_t*>(arr_ptr);
    const int32_t cur_cap = *reinterpret_cast<const int32_t*>(arr + 0x10u);
    if (need_cap <= cur_cap) return;
    const int32_t new_cap = (need_cap < cur_cap * 2) ? (cur_cap * 2) : need_cap;
    auto* new_buf = static_cast<mts::S7ModChild32*>(
        std::malloc(static_cast<size_t>(new_cap) * sizeof(mts::S7ModChild32)));
    const int32_t cur_sz = *reinterpret_cast<const int32_t*>(arr + 0x14u);
    const auto* old_buf = *reinterpret_cast<const mts::S7ModChild32* const*>(arr + 0x08u);
    if (cur_sz > 0 && old_buf) {
        std::memcpy(new_buf, old_buf, static_cast<size_t>(cur_sz) * sizeof(mts::S7ModChild32));
    }
    if (old_buf) {
        std::free(const_cast<mts::S7ModChild32*>(old_buf));
    }
    *reinterpret_cast<mts::S7ModChild32**>(arr + 0x08u) = new_buf;
    *reinterpret_cast<int32_t*>(arr + 0x10u)            = new_cap;
}

void* __fastcall mock_pooled_mod_addref(const void* mod, void* /*fl*/) {
    auto* mb = static_cast<uint8_t*>(const_cast<void*>(mod));
    _InterlockedIncrement(reinterpret_cast<volatile long*>(mb + 0xb8u));
    return const_cast<void*>(mod);
}

void __fastcall mock_pooled_mod_release_dummy(void* /*mod*/, void* /*fl*/) {}
void* __fastcall mock_mod_clone_entry_dummy(const void* /*mod*/, void* /*fl*/) { return nullptr; }

void* __fastcall mock_foreign_mod_clone(const void* mod, void* /*fl*/) {
    g_mock_foreign_mod_clones.fetch_add(1u, std::memory_order_relaxed);
    auto* mb = static_cast<uint8_t*>(const_cast<void*>(mod));
    _InterlockedIncrement(reinterpret_cast<volatile long*>(mb + 0xb8u));
    return const_cast<void*>(mod);
}

void __fastcall mock_foreign_mod_release(void* mod, void* /*fl*/) {
    g_mock_foreign_mod_releases.fetch_add(1u, std::memory_order_relaxed);
    auto* mb = static_cast<uint8_t*>(mod);
    _InterlockedExchangeAdd(reinterpret_cast<volatile long*>(mb + 0xb8u), -1L);
}

void destroy_mock_pooled_mod_raw(const mts::S7MockModHost& host, uint8_t* blk) {
    if (!blk) return;
    void* name = *reinterpret_cast<void**>(blk + 0xa0u);
    if (name && name != host.empty_str_obj) {
        void** lvt = *reinterpret_cast<void***>(name);
        reinterpret_cast<void(__fastcall*)(void*)>(lvt[0])(name);
    }
    void* ch_buf = *reinterpret_cast<void**>(blk + 0x90u);
    if (ch_buf) std::free(ch_buf);
    void* vals_buf = *reinterpret_cast<void**>(blk + 0x38u);
    if (vals_buf && vals_buf != (blk + 0x48u)) std::free(vals_buf);
    void* ids_buf = *reinterpret_cast<void**>(blk + 0x10u);
    if (ids_buf && ids_buf != (blk + 0x20u)) std::free(ids_buf);
    mock_aligned_delete(blk, 0x100u, 0x40u);
}

void drain_mock_freelist(const mts::S7MockModHost& host, mts::S7ModFreelist& fl) {
    uint8_t* cur = fl.head;
    while (cur) {
        uint8_t* next = *reinterpret_cast<uint8_t**>(cur + 0xc0u);
        destroy_mock_pooled_mod_raw(host, cur);
        cur = next;
    }
    fl.head = nullptr;
    fl.tail = nullptr;
}

struct MockModEnv {
    void* vt_pooled_mod[16]{};
    void* vt_static_mod[16]{};
    void* vt_foreign_mod[16]{};
    void* vt_empty_lbl[6]{};
    void* vt_simple64_lbl[6]{};
    void* vt_str_lbl[6]{};
    void* vt_foreign_lbl[6]{};

    MockLabel            empty_str{};
    std::vector<uint8_t> defs;
    mts::S7MockModHost   host{};

    MockModEnv() : defs(64u * mts::s7_popmod_rva::kModDefStride, 0u) {
        // Modifier definition table: id 0 & id 7 have category 0 (filtered out); all others active
        for (size_t id = 1; id < 64u; ++id) {
            const uint32_t cat = (id == 7u) ? 0u : static_cast<uint32_t>(1u << (id % 28u));
            *reinterpret_cast<uint32_t*>(
                defs.data() + id * mts::s7_popmod_rva::kModDefStride + mts::s7_popmod_rva::kModDefCatOff) = cat;
        }

        vt_pooled_mod[10]  = reinterpret_cast<void*>(&mock_pooled_mod_addref);
        vt_pooled_mod[11]  = reinterpret_cast<void*>(&mock_pooled_mod_release_dummy);

        vt_static_mod[10]  = reinterpret_cast<void*>(&mock_mod_clone_entry_dummy);
        vt_static_mod[11]  = reinterpret_cast<void*>(&mock_vfn_ret0);

        vt_foreign_mod[10] = reinterpret_cast<void*>(&mock_foreign_mod_clone);
        vt_foreign_mod[11] = reinterpret_cast<void*>(&mock_foreign_mod_release);

        vt_empty_lbl[0]    = reinterpret_cast<void*>(&mock_vfn_ret0);
        vt_empty_lbl[1]    = reinterpret_cast<void*>(&mock_vfn_ret_self);

        vt_simple64_lbl[0] = reinterpret_cast<void*>(&mock_label_rel_simple64);
        vt_simple64_lbl[1] = reinterpret_cast<void*>(&mock_label_addref);

        vt_str_lbl[0]      = reinterpret_cast<void*>(&mock_label_rel_str);
        vt_str_lbl[1]      = reinterpret_cast<void*>(&mock_label_addref);

        vt_foreign_lbl[0]  = reinterpret_cast<void*>(&mock_foreign_label_release);
        vt_foreign_lbl[1]  = reinterpret_cast<void*>(&mock_foreign_label_addref);

        empty_str.vtable   = vt_empty_lbl;
        empty_str.refcount = 1;
        empty_str.tag      = 0;

        host.vtable_pooled_mod     = reinterpret_cast<uintptr_t>(vt_pooled_mod);
        host.vtable_ids_arr        = 0xAAA1ULL;
        host.vtable_vals_arr       = 0xAAA2ULL;
        host.vtable_children_arr   = 0xAAA3ULL;
        host.empty_str_obj         = &empty_str;
        host.defs_table_base       = defs.data();

        host.va_vfn_ret0           = reinterpret_cast<void*>(&mock_vfn_ret0);
        host.va_vfn_ret_self       = reinterpret_cast<void*>(&mock_vfn_ret_self);
        host.va_pooled_mod_addref  = reinterpret_cast<void*>(&mock_pooled_mod_addref);
        host.va_pooled_mod_release = reinterpret_cast<void*>(&mock_pooled_mod_release_dummy);
        host.va_mod_clone_entry    = reinterpret_cast<void*>(&mock_mod_clone_entry_dummy);
        host.va_label_addref       = reinterpret_cast<void*>(&mock_label_addref);
        host.va_label_rel_simple64 = reinterpret_cast<void*>(&mock_label_rel_simple64);
        host.va_label_rel_str      = reinterpret_cast<void*>(&mock_label_rel_str);

        host.fn_aligned_malloc     = &mock_aligned_malloc;
        host.fn_aligned_delete     = &mock_aligned_delete;
        host.fn_reserve_ids        = &mock_reserve_ids;
        host.fn_reserve_vals       = &mock_reserve_vals;
        host.fn_reserve_children   = &mock_reserve_children;
        host.use_avx2              = mts::s7_popmod_cpu_supports_avx2();
    }

    MockLabel* make_label(void** vt, uint32_t tag) {
        auto* lbl = static_cast<MockLabel*>(mock_aligned_malloc(sizeof(MockLabel), 64u));
        std::memset(lbl, 0, sizeof(MockLabel));
        lbl->vtable   = vt;
        lbl->refcount = 1;
        lbl->tag      = tag;
        return lbl;
    }

    void init_static_mod(
        uint8_t* mod_256b,
        void** vt,
        void* label,
        const mts::S7ModEntry16* entries,
        int32_t count)
    {
        std::memset(mod_256b, 0, 256u);
        *reinterpret_cast<void***>(mod_256b + 0x00u)  = vt;
        *reinterpret_cast<void**>(mod_256b + 0x10u)   = mod_256b + 0x20u;
        *reinterpret_cast<uint64_t*>(mod_256b + 0x18u)= 4ULL;
        *reinterpret_cast<void**>(mod_256b + 0x38u)   = mod_256b + 0x48u;
        *reinterpret_cast<uint64_t*>(mod_256b + 0x40u)= 4ULL;
        *reinterpret_cast<void**>(mod_256b + 0xa0u)   = label ? label : &empty_str;
        *reinterpret_cast<int32_t*>(mod_256b + 0xa8u) = 1;
        *reinterpret_cast<uint32_t*>(mod_256b + 0xacu)= 0xFFFFFFFFu;
        mod_256b[0xb0u]                               = 1u;
        *reinterpret_cast<int32_t*>(mod_256b + 0xb8u) = 1;

        if (count > 4) {
            mock_reserve_ids(mod_256b + 0x08u, count);
            mock_reserve_vals(mod_256b + 0x30u, count);
        }
        int32_t* ids = *reinterpret_cast<int32_t**>(mod_256b + 0x10u);
        auto* vals   = *reinterpret_cast<mts::S7ModEntry16**>(mod_256b + 0x38u);
        for (int32_t i = 0; i < count; ++i) {
            ids[i]  = entries[i].id;
            vals[i] = entries[i];
        }
        *reinterpret_cast<int32_t*>(mod_256b + 0x1cu) = count;
        *reinterpret_cast<int32_t*>(mod_256b + 0x44u) = count;
    }
};

void test_clone_release_and_bug1_foreign_vtables() {
    MockModEnv env;
    g_mock_aligned_allocs.store(0u);
    g_mock_aligned_frees.store(0u);
    g_mock_label_str_releases.store(0u);
    g_mock_foreign_label_addrefs.store(0u);
    g_mock_foreign_label_releases.store(0u);
    g_mock_foreign_mod_clones.store(0u);
    g_mock_foreign_mod_releases.store(0u);

    mts::S7ModFreelist parent_tls_fl{ nullptr, nullptr, nullptr };
    mts::S7ModFreelist local_fl{ nullptr, nullptr, &parent_tls_fl };

    MockLabel* lbl_simple  = env.make_label(env.vt_simple64_lbl, 101u);
    MockLabel* lbl_str     = env.make_label(env.vt_str_lbl,      102u);
    MockLabel* lbl_foreign = env.make_label(env.vt_foreign_lbl,  103u);

    // Source modifier with 6 entries (>4 SBO -> exercises heap Reserve + cat==0 filtering on id==7!)
    alignas(64) uint8_t src_mod[256];
    const mts::S7ModEntry16 kEntries[6] = {
        {  100000LL,  1, 0 },
        { -250000LL,  2, 0 },
        {  999999LL,  7, 0 }, // id 7 has category 0 -> filtered out by CopyScaled!
        {   50000LL,  3, 0 },
        {  750000LL,  4, 0 },
        {  125000LL,  5, 0 },
    };
    env.init_static_mod(src_mod, env.vt_static_mod, lbl_simple, kEntries, 6);

    // Attach 3 children to src_mod:
    //   [0] static modifier child (cloned recursively via va_mod_clone_entry) with string label
    //   [1] already-pooled modifier child (AddRef'd via va_pooled_mod_addref) with empty_str
    //   [2] FOREIGN third-party vtable modifier child + FOREIGN third-party label (Bug #1 regression!)
    alignas(64) uint8_t child_static[256];
    const mts::S7ModEntry16 kChildEnt[2] = { { 20000LL, 8, 0 }, { 30000LL, 9, 0 } };
    env.init_static_mod(child_static, env.vt_static_mod, &env.empty_str, kChildEnt, 2);

    auto* child_pooled = static_cast<uint8_t*>(
        mts::s7_clone_modifier_with_host(env.host, child_static, &local_fl));
    check(child_pooled != nullptr, "initial pooled child clone succeeded");

    alignas(64) uint8_t child_foreign[256];
    env.init_static_mod(child_foreign, env.vt_foreign_mod, lbl_foreign, kChildEnt, 1);

    mock_reserve_children(src_mod + 0x88u, 3);
    auto* src_ch = *reinterpret_cast<mts::S7ModChild32**>(src_mod + 0x90u);
    src_ch[0] = { child_static,  100000LL, lbl_str,         0xFFFFFFFFu, 1u, {0,0,0} };
    src_ch[1] = { child_pooled,   50000LL, &env.empty_str,  0x0000FFFFu, 0u, {0,0,0} };
    src_ch[2] = { child_foreign, 100000LL, lbl_foreign,     0xFFFFFFFFu, 1u, {0,0,0} };
    *reinterpret_cast<int32_t*>(src_mod + 0x9cu) = 3;

    // 1. Clone src_mod on empty freelists -> allocates root + child[0] fresh
    auto* cloned1 = static_cast<uint8_t*>(
        mts::s7_clone_modifier_with_host(env.host, src_mod, &local_fl));
    check(cloned1 != nullptr, "s7_clone_modifier_with_host root clone succeeded");
    check(*reinterpret_cast<int32_t*>(cloned1 + 0x1cu) == 5 &&
          *reinterpret_cast<int32_t*>(cloned1 + 0x44u) == 5,
          "cat==0 modifier entry filtered out (6 -> 5 entries)");

    const auto* c1_vals = *reinterpret_cast<const mts::S7ModEntry16* const*>(cloned1 + 0x38u);
    check(c1_vals[0].id == 1 && c1_vals[1].id == 2 && c1_vals[2].id == 3 &&
          c1_vals[3].id == 4 && c1_vals[4].id == 5 && c1_vals[1].val == -250000LL,
          "cloned modifier entries preserve exact fixed-point order and signed values");
    check(*reinterpret_cast<int32_t*>(cloned1 + 0x9cu) == 3, "cloned1 has 3 children");
    check(lbl_simple->refcount == 2,  "simple64 label refcount incremented on clone");
    check(lbl_str->refcount == 2,     "str label refcount incremented on child clone");
    check(lbl_foreign->refcount == 2, "Bug #1: foreign label AddRef invoked normally");
    check(*reinterpret_cast<int32_t*>(child_pooled + 0xb8u) == 2, "pooled child refcount incremented to 2");
    check(*reinterpret_cast<int32_t*>(child_foreign + 0xb8u) == 2 &&
          g_mock_foreign_mod_clones.load() == 1u &&
          g_mock_foreign_label_addrefs.load() == 1u,
          "Bug #1: foreign CModifier vtable[10] Clone invoked normally without rejection");

    // 2. Release cloned1's children onto parent_tls_fl via S7D2 (0x002d8ff0)
    mts::s7_release_children_with_host(env.host, cloned1 + 0x88u, &parent_tls_fl);
    check(*reinterpret_cast<int32_t*>(cloned1 + 0x9cu) == 0, "S7D2 zeroes children.size");
    check(parent_tls_fl.head != nullptr && parent_tls_fl.tail == parent_tls_fl.head,
          "S7D2 recycled sole-owner child[0] onto parent_tls_fl");
    check(*reinterpret_cast<int32_t*>(child_pooled + 0xb8u) == 1,
          "S7D2 decremented shared child_pooled refcount (2 -> 1) without premature recycle");
    check(*reinterpret_cast<int32_t*>(child_foreign + 0xb8u) == 1 &&
          g_mock_foreign_mod_releases.load() == 1u &&
          g_mock_foreign_label_releases.load() == 1u,
          "Bug #1: S7D2 invoked foreign CModifier vtable[11] and foreign label vtable[0] normally");
    check(lbl_str->refcount == 1 && g_mock_label_str_releases.load() == 1u,
          "S7D2 released str label cleanly");

    // 3. Verify parent_tls_fl pop path in S7D1 (`local_fl.head == nullptr`, `parent_tls_fl.head != nullptr`)
    const uint32_t allocs_before = g_mock_aligned_allocs.load();
    auto* popped_from_tls = static_cast<uint8_t*>(
        mts::s7_clone_modifier_with_host(env.host, child_static, &local_fl));
    check(popped_from_tls != nullptr &&
          g_mock_aligned_allocs.load() == allocs_before &&
          parent_tls_fl.head == nullptr && parent_tls_fl.tail == nullptr,
          "S7D1 pops recycled block from fl->parent_tls with 0 heap allocations and clears tail");

    // Push popped_from_tls onto local_fl and verify local_fl pop path
    local_fl.head = popped_from_tls;
    local_fl.tail = popped_from_tls;
    *reinterpret_cast<int32_t*>(popped_from_tls + 0xb8u) = 0;
    auto* popped_from_local = static_cast<uint8_t*>(
        mts::s7_clone_modifier_with_host(env.host, child_static, &local_fl));
    check(popped_from_local == popped_from_tls &&
          g_mock_aligned_allocs.load() == allocs_before &&
          local_fl.head == nullptr && local_fl.tail == nullptr,
          "S7D1 pops recycled block from fl->head with 0 heap allocations");

    // Clean up all mock blocks & labels and assert 0 memory leaks!
    destroy_mock_pooled_mod_raw(env.host, popped_from_local);
    destroy_mock_pooled_mod_raw(env.host, cloned1);
    destroy_mock_pooled_mod_raw(env.host, child_pooled);
    std::free(*reinterpret_cast<void**>(src_mod + 0x90u));
    std::free(*reinterpret_cast<void**>(src_mod + 0x38u));
    std::free(*reinterpret_cast<void**>(src_mod + 0x10u));

    mock_label_rel_simple64(lbl_simple);
    mock_label_rel_str(lbl_str);
    mock_foreign_label_release(lbl_foreign);
    drain_mock_freelist(env.host, local_fl);
    drain_mock_freelist(env.host, parent_tls_fl);

    check(g_mock_aligned_allocs.load() == g_mock_aligned_frees.load(),
          "100% of 64B/256B aligned allocations freed with 0 leaks");
}

// ============================================================================
// 5. Live Near-Exec x64 Machine-Code Thunk Test for S7D3 (0x006ebed0 @ +0x10)
// ============================================================================
struct ThunkCapture {
    uint8_t  mode_return = 1u;
    void*    got_dst     = nullptr;
    void*    got_src     = nullptr;
    int64_t  got_scale   = 0;
    uint32_t got_mask    = 0;
    uint32_t body_calls  = 0;
    uint32_t orig_calls  = 0;
};

ThunkCapture g_thunk_cap{};

uint8_t __fastcall mock_s7d3_body_handler(void* dst, void* src, int64_t scale, uint32_t inc_mask) {
    ++g_thunk_cap.body_calls;
    g_thunk_cap.got_dst   = dst;
    g_thunk_cap.got_src   = src;
    g_thunk_cap.got_scale = scale;
    g_thunk_cap.got_mask  = inc_mask;
    return g_thunk_cap.mode_return;
}

void __fastcall mock_orig_6ebed0_callee(void* dst, void* src, int64_t scale, uint32_t inc_mask) {
    ++g_thunk_cap.orig_calls;
    *reinterpret_cast<int64_t*>(dst)  = scale + 777LL;
    *reinterpret_cast<uint32_t*>(src) = inc_mask ^ 0x55AA55AAu;
}

void test_live_6ebed0_near_exec_thunk_abi() {
    // Construct a real executable mock of 0x006ebec0..0x006ebfba in near-exec memory:
    //   +0x00..+0x0F (exact 16B outer prologue of 0x006ebec0):
    //     48 89 6C 24 18             mov  [rsp + 0x18], rbp
    //     56                         push rsi
    //     57                         push rdi
    //     41 56                      push r14
    //     48 83 EC 40                sub  rsp, 0x40
    //     48 8B F1                   mov  rsi, rcx
    //   +0x10..+0x1B (exact 12B signature of 0x006ebed0):
    //     48 89 5C 24 60             mov  [rsp + 0x60], rbx
    //     48 8B CA                   mov  rcx, rdx
    //     4C 89 7C 24 68             mov  [rsp + 0x68], r15
    //   +0x1D..: restore rcx=rsi, call mock_orig_6ebed0_callee(rsi, rdx, r8, r9d), then exact epilogue!
    uint8_t* slab = static_cast<uint8_t*>(
        mts::mts_alloc_near_exec(reinterpret_cast<uintptr_t>(&mock_orig_6ebed0_callee), 256u));
    check(slab != nullptr, "allocated near-exec slab for S7D3 live thunk test");
    if (!slab) return;

    static constexpr uint8_t kMockFn6ebec0[] = {
        // +0x00: exact 16B outer prologue
        0x48, 0x89, 0x6C, 0x24, 0x18,
        0x56, 0x57, 0x41, 0x56,
        0x48, 0x83, 0xEC, 0x40,
        0x48, 0x8B, 0xF1,
        // +0x10: exact 12B 0x006ebed0 prologue
        0x48, 0x89, 0x5C, 0x24, 0x60,
        0x48, 0x8B, 0xCA,
        0x4C, 0x89, 0x7C, 0x24, 0x68,
        // +0x1D: test rbx/r15 clobber + call mock_orig_6ebed0_callee(rsi, rdx, r8, r9)
        0x48, 0xBB, 0xEF,0xBE,0xAD,0xDE,0x01,0x02,0x03,0x04, // movabs rbx, dummy
        0x49, 0xBF, 0xFE,0xCA,0xEF,0xBE,0x05,0x06,0x07,0x08, // movabs r15, dummy
        0x48, 0x8B, 0xCE,                                     // mov rcx, rsi
        0x48, 0xB8, 0,0,0,0,0,0,0,0,                          // movabs rax, mock_orig_6ebed0_callee (+0x36)
        0xFF, 0xD0,                                           // call rax
        // Restore rbx, r15, rbp and epilogue matching 0x006ebf67 / 0x006ebfad
        0x48, 0x8B, 0x5C, 0x24, 0x60,                         // mov rbx, [rsp + 0x60]
        0x4C, 0x8B, 0x7C, 0x24, 0x68,                         // mov r15, [rsp + 0x68]
        0x48, 0x8B, 0x6C, 0x24, 0x70,                         // mov rbp, [rsp + 0x70]
        0x48, 0x83, 0xC4, 0x40,                               // add rsp, 0x40
        0x41, 0x5E,                                           // pop r14
        0x5F,                                                 // pop rdi
        0x5E,                                                 // pop rsi
        0xC3                                                  // ret
    };

    std::memcpy(slab, kMockFn6ebec0, sizeof(kMockFn6ebec0));
    const uint64_t callee_va = reinterpret_cast<uint64_t>(&mock_orig_6ebed0_callee);
    std::memcpy(slab + 0x36u, &callee_va, sizeof(callee_va));
    FlushInstructionCache(GetCurrentProcess(), slab, sizeof(kMockFn6ebec0));

    uint8_t* thunk_code = slab + 128u;
    void* orig_tramp = nullptr;
    check(mts::s7_emit_add_child_body_thunk(thunk_code, &mock_s7d3_body_handler, &orig_tramp),
          "s7_emit_add_child_body_thunk emitted 82B stub");

    const mts::S7PopModVerifyEntry* entries = nullptr;
    mts::get_s7_popmod_verify_table(&entries);
    const bool hooked = mts::mts_install_detour(
        "Test_S7D3_6ebed0",
        reinterpret_cast<uintptr_t>(slab + 0x10u),
        thunk_code,
        &orig_tramp,
        entries[2].expected_bytes,
        entries[2].len);
    check(hooked && orig_tramp != nullptr, "mts_install_detour succeeded at mock +0x10 (0x006ebed0)");

    using MockAddChildEntryFn = void (__fastcall*)(void* dst, void* src, int64_t scale, uint32_t inc_mask);
    auto fn_entry = reinterpret_cast<MockAddChildEntryFn>(slab);

    int64_t  dst_val = 0;
    uint32_t src_val = 0;

    // Mode 1: Fast path (handler returns 1 -> skips orig body, unwinds 0x006ebec0 frame cleanly!)
    g_thunk_cap = {};
    g_thunk_cap.mode_return = 1u;
    fn_entry(&dst_val, &src_val, 150000LL, 0x00020000u);
    check(g_thunk_cap.body_calls == 1u && g_thunk_cap.orig_calls == 0u &&
          g_thunk_cap.got_dst == &dst_val && g_thunk_cap.got_src == &src_val &&
          g_thunk_cap.got_scale == 150000LL && g_thunk_cap.got_mask == 0x00020000u,
          "S7D3 near-exec thunk fast path (al==1) delivers exact 4 args and unwinds cleanly");

    // Mode 2: Fallback path (handler returns 0 -> restores volatile args and executes orig_trampoline!)
    g_thunk_cap.mode_return = 0u;
    fn_entry(&dst_val, &src_val, 250000LL, 0x12345678u);
    check(g_thunk_cap.body_calls == 2u && g_thunk_cap.orig_calls == 1u &&
          dst_val == 250777LL && src_val == (0x12345678u ^ 0x55AA55AAu),
          "S7D3 near-exec thunk fallback path (al==0) restores rcx/rdx/r8/r9 and runs original body");

    mts::mts_uninstall_all_detours();
}

// ============================================================================
// 6. 12-Thread Concurrency Stress, INI Config, Lifecycle & JSON Telemetry
// ============================================================================
struct WorkerStressCtx {
    MockModEnv*          env;
    const uint8_t*       shared_src_mod;
    const int32_t*       shared_planet_ids;
    int32_t              planet_id_cnt;
    uint32_t             expected_planet_mask;
    std::atomic<int32_t> errors{0};
};

DWORD WINAPI stress_worker_proc(LPVOID param) {
    auto* const ctx = static_cast<WorkerStressCtx*>(param);
    mts::S7ModFreelist tls_parent{ nullptr, nullptr, nullptr };
    mts::S7ModFreelist node_fl{ nullptr, nullptr, &tls_parent };

    for (int iter = 0; iter < 1500; ++iter) {
        bool hit = false;
        const uint32_t m = mts::s7_lookup_or_compute_cat_mask(
            ctx->shared_planet_ids,
            ctx->shared_planet_ids,
            ctx->planet_id_cnt,
            ctx->env->defs.data(),
            ctx->env->host.use_avx2,
            &hit);
        if (m != ctx->expected_planet_mask || (iter > 0 && !hit)) {
            ctx->errors.fetch_add(1, std::memory_order_relaxed);
            break;
        }

        // Simulate CPopGroup daily modifier rebuild: clone 4 child modifiers, then clear & recycle!
        void* clones[4] = {};
        for (int k = 0; k < 4; ++k) {
            clones[k] = mts::s7_clone_modifier_with_host(ctx->env->host, ctx->shared_src_mod, &node_fl);
            if (!clones[k]) {
                ctx->errors.fetch_add(1, std::memory_order_relaxed);
                break;
            }
        }

        alignas(16) uint8_t fake_parent_arr[24] = {};
        mts::S7ModChild32 ch_entries[4] = {};
        for (int k = 0; k < 4; ++k) {
            ch_entries[k] = { clones[k], 100000LL, &ctx->env->empty_str, 0xFFFFFFFFu, 0u, {0,0,0} };
        }
        *reinterpret_cast<mts::S7ModChild32**>(fake_parent_arr + 0x08u) = ch_entries;
        *reinterpret_cast<int32_t*>(fake_parent_arr + 0x10u)            = 4;
        *reinterpret_cast<int32_t*>(fake_parent_arr + 0x14u)            = 4;

        // Alternate releasing into node_fl and tls_parent just like 0x00359ee0!
        mts::s7_release_children_with_host(
            ctx->env->host,
            fake_parent_arr,
            (iter & 1) ? &tls_parent : &node_fl);
    }

    drain_mock_freelist(ctx->env->host, node_fl);
    drain_mock_freelist(ctx->env->host, tls_parent);
    return 0;
}

void test_multithreaded_12worker_stress_and_lifecycle() {
    MockModEnv env;
    g_mock_aligned_allocs.store(0u);
    g_mock_aligned_frees.store(0u);

    MockLabel* shared_lbl = env.make_label(env.vt_simple64_lbl, 777u);
    alignas(64) uint8_t shared_src[256];
    const mts::S7ModEntry16 kSharedEnt[3] = {
        { 100000LL, 2, 0 },
        {  50000LL, 5, 0 },
        { -25000LL, 9, 0 },
    };
    env.init_static_mod(shared_src, env.vt_static_mod, shared_lbl, kSharedEnt, 3);

    std::vector<int32_t> planet_ids(96);
    for (int32_t i = 0; i < 96; ++i) {
        planet_ids[static_cast<size_t>(i)] = (i % 20) + 1;
    }

    WorkerStressCtx ctx{};
    ctx.env                  = &env;
    ctx.shared_src_mod       = shared_src;
    ctx.shared_planet_ids    = planet_ids.data();
    ctx.planet_id_cnt        = 96;
    ctx.expected_planet_mask = mts::s7_scan_mod_cat_mask_vanilla(planet_ids.data(), 96, env.defs.data());

    constexpr uint32_t kNumThreads = 12u;
    HANDLE threads[kNumThreads]{};
    for (uint32_t t = 0; t < kNumThreads; ++t) {
        threads[t] = CreateThread(nullptr, 0, &stress_worker_proc, &ctx, 0, nullptr);
        check(threads[t] != nullptr, "spawned stress worker thread");
    }
    WaitForMultipleObjects(kNumThreads, threads, TRUE, 30000);
    for (uint32_t t = 0; t < kNumThreads; ++t) {
        if (threads[t]) CloseHandle(threads[t]);
    }

    check(ctx.errors.load() == 0, "12-worker x 1,500-iter parallel stress had 0 mask/clone errors");
    check(shared_lbl->refcount == 1, "shared refcounted label returned to exact refcount == 1 after 72,000 atomic ops");
    mock_label_rel_simple64(shared_lbl);
    check(g_mock_aligned_allocs.load() == g_mock_aligned_frees.load(),
          "12-worker parallel stress freed 100% of pooled blocks with 0 leaks");

    // Test MTS_OPT_S7_POPMOD=0 disable contract, default-true master enable, & post-shutdown cache re-init safety
    SetEnvironmentVariableW(L"MTS_OPT_S7_POPMOD", L"0");

    mts::MtContext mt_ctx{};
    mt_ctx.exe_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    const mts::OptModuleResult off_res = mts::init_opt_s7_popmod(mt_ctx);
    check(!off_res.enabled && !off_res.installed && off_res.hooks_ok == 0u,
          "init_opt_s7_popmod cleanly disables when MTS_OPT_S7_POPMOD=0");
    SetEnvironmentVariableW(L"MTS_OPT_S7_POPMOD", nullptr);
    check(mts::mts_env_bool(L"MTS_OPT_S7_POPMOD", true),
          "MTS_OPT_S7_POPMOD defaults to true when unset");

    // Shutdown & verify UAF-free re-allocation on subsequent cache lookup
    mts::shutdown_opt_s7_popmod(false);
    bool post_shutdown_hit = true;
    const uint32_t post_m = mts::s7_lookup_or_compute_cat_mask(
        planet_ids.data(), planet_ids.data(), 96, env.defs.data(), env.host.use_avx2, &post_shutdown_hit);
    check(post_m == ctx.expected_planet_mask && !post_shutdown_hit,
          "post-shutdown cat_mask_cache lookup safely reallocates without dangling TLS pointer");

    char json_buf[2048] = {};
    size_t jpos = 0;
    mts::append_opt_s7_popmod_json(json_buf, sizeof(json_buf), &jpos);
    check(jpos > 64u &&
          std::strstr(json_buf, "\"clone_calls\":") != nullptr &&
          std::strstr(json_buf, "\"release_calls\":") != nullptr &&
          std::strstr(json_buf, "\"verify_mismatches\": 0") != nullptr,
          "append_opt_s7_popmod_json emits valid Stage 7D telemetry JSON with 0 mismatches");

    mts::shutdown_opt_s7_popmod(false);
}

// ============================================================================
// 7. Full Sparse-PE End-to-End init_opt_s7_popmod + MTS_S7_POPMOD_VERIFY=1 Test
// ============================================================================
MockModEnv* g_e2e_env = nullptr;
uint32_t    g_e2e_ensure_calls = 0;
uint32_t    g_e2e_addmod_calls = 0;
uint32_t    g_e2e_markdirty_calls = 0;
uint32_t    g_e2e_regparent_calls = 0;
uint32_t    g_e2e_last_dirty_mask = 0;

void* __fastcall e2e_vanilla_ref_clone(const void* src_ptr, void* fl_ptr) {
    // Independent vanilla reference clone used by orig_mod_clone under MTS_S7_POPMOD_VERIFY=1
    const auto* src = static_cast<const uint8_t*>(src_ptr);
    auto* fl        = static_cast<mts::S7ModFreelist*>(fl_ptr);
    uint8_t* blk    = fl->head;
    if (blk) {
        uint8_t* nxt = *reinterpret_cast<uint8_t**>(blk + 0xc0u);
        fl->head = nxt;
        if (!nxt) fl->tail = nullptr;
    } else {
        blk = static_cast<uint8_t*>(mock_aligned_malloc(0x100u, 0x40u));
        std::memset(blk, 0, 0x100u);
        *reinterpret_cast<uintptr_t*>(blk + 0x00u) = g_e2e_env->host.vtable_pooled_mod;
        *reinterpret_cast<uintptr_t*>(blk + 0x08u) = g_e2e_env->host.vtable_ids_arr;
        *reinterpret_cast<void**>(blk + 0x10u)     = blk + 0x20u;
        *reinterpret_cast<uint64_t*>(blk + 0x18u)  = 4ULL;
        *reinterpret_cast<uintptr_t*>(blk + 0x30u) = g_e2e_env->host.vtable_vals_arr;
        *reinterpret_cast<void**>(blk + 0x38u)     = blk + 0x48u;
        *reinterpret_cast<uint64_t*>(blk + 0x40u)  = 4ULL;
        *reinterpret_cast<uintptr_t*>(blk + 0x88u) = g_e2e_env->host.vtable_children_arr;
        *reinterpret_cast<void**>(blk + 0xa0u)     = g_e2e_env->host.empty_str_obj;
    }
    *reinterpret_cast<int32_t*>(blk + 0xb8u) = 1;
    *reinterpret_cast<void**>(blk + 0xc0u)   = nullptr;
    blk[0xb0u] = src[0xb0u];
    *reinterpret_cast<int32_t*>(blk + 0xa8u)  = *reinterpret_cast<const int32_t*>(src + 0xa8u);
    *reinterpret_cast<uint32_t*>(blk + 0xacu) = *reinterpret_cast<const uint32_t*>(src + 0xacu);

    void* sname = *reinterpret_cast<void* const*>(src + 0xa0u);
    void* dname = *reinterpret_cast<void* const*>(blk + 0xa0u);
    if (sname != dname) {
        void** svt = *reinterpret_cast<void***>(sname);
        void* nn   = reinterpret_cast<void*(__fastcall*)(void*)>(svt[1])(sname);
        void** dvt = *reinterpret_cast<void***>(dname);
        reinterpret_cast<void(__fastcall*)(void*)>(dvt[0])(dname);
        *reinterpret_cast<void**>(blk + 0xa0u) = nn;
    }

    const int32_t sn = *reinterpret_cast<const int32_t*>(src + 0x44u);
    if (sn > *reinterpret_cast<const int32_t*>(blk + 0x18u)) mock_reserve_ids(blk + 0x08u, sn);
    if (sn > *reinterpret_cast<const int32_t*>(blk + 0x40u)) mock_reserve_vals(blk + 0x30u, sn);
    const auto* svals = *reinterpret_cast<const mts::S7ModEntry16* const*>(src + 0x38u);
    int32_t* dids     = *reinterpret_cast<int32_t**>(blk + 0x10u);
    auto* dvals       = *reinterpret_cast<mts::S7ModEntry16**>(blk + 0x38u);
    int32_t out_n     = 0;
    for (int32_t i = 0; i < sn; ++i) {
        const uint32_t cat = *reinterpret_cast<const uint32_t*>(
            g_e2e_env->defs.data() + static_cast<ptrdiff_t>(svals[i].id) * 0xb0 + 0x9c);
        if (cat == 0u) continue;
        dids[out_n]  = svals[i].id;
        dvals[out_n] = svals[i];
        ++out_n;
    }
    *reinterpret_cast<int32_t*>(blk + 0x1cu) = out_n;
    *reinterpret_cast<int32_t*>(blk + 0x44u) = out_n;
    *reinterpret_cast<int32_t*>(blk + 0x9cu) = 0;
    return blk;
}

void __fastcall e2e_pooled_mod_release(void* mod_ptr, void* fl_ptr) {
    auto* mb = static_cast<uint8_t*>(mod_ptr);
    auto* fl = static_cast<mts::S7ModFreelist*>(fl_ptr);
    if (_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(mb + 0xb8u), -1L) == 1L) {
        if (!fl->head) fl->head = mb;
        else *reinterpret_cast<uint8_t**>(fl->tail + 0xc0u) = mb;
        fl->tail = mb;
        *reinterpret_cast<int32_t*>(mb + 0x1cu) = 0;
        *reinterpret_cast<int32_t*>(mb + 0x44u) = 0;
        *reinterpret_cast<int32_t*>(mb + 0x9cu) = 0;
    }
}

void __fastcall e2e_vanilla_ref_release(void* arr_ptr, void* fl_ptr) {
    mts::s7_release_children_with_host(g_e2e_env->host, arr_ptr, static_cast<mts::S7ModFreelist*>(fl_ptr));
}

void __fastcall e2e_ensure_updated(void* /*node*/) { ++g_e2e_ensure_calls; }
void __fastcall e2e_mod_add_mod(void*, const void*, void*, int64_t, uint32_t, uint32_t, void* const*) { ++g_e2e_addmod_calls; }
void __fastcall e2e_mod_mark_dirty(void*, uint32_t mask) { ++g_e2e_markdirty_calls; g_e2e_last_dirty_mask = mask; }
void __fastcall e2e_reg_parent_child(void*, void*) { ++g_e2e_regparent_calls; }

void write_abs_jmp12(uint8_t* dst, void* target_fn) {
    dst[0] = 0x48;
    dst[1] = 0xB8;
    const uint64_t va = reinterpret_cast<uint64_t>(target_fn);
    std::memcpy(dst + 2, &va, 8u);
    dst[10] = 0xFF;
    dst[11] = 0xE0;
}

void test_end_to_end_init_and_shadow_verifier() {
    // Reserve sparse 56 MiB synthetic PE image (0 KB physical RAM until individual 4 KB pages are committed)
    uint8_t* base = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x03600000u, MEM_RESERVE, PAGE_NOACCESS));
    check(base != nullptr, "reserved sparse 56 MiB synthetic PE image for end-to-end S7D test");
    if (!base) return;

    auto commit_rva = [&](uint32_t rva, size_t len) -> uint8_t* {
        const uintptr_t start_pg = reinterpret_cast<uintptr_t>(base + rva) & ~uintptr_t(0xFFFu);
        const uintptr_t end_pg   = (reinterpret_cast<uintptr_t>(base + rva + len) + 0xFFFu) & ~uintptr_t(0xFFFu);
        void* p = VirtualAlloc(reinterpret_cast<void*>(start_pg), end_pg - start_pg,
                               MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        return p ? (base + rva) : nullptr;
    };

    MockModEnv env;
    g_e2e_env = &env;

    // Commit helper stubs at exact Stellaris v4.6.2 RVAs
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kVfnRet0Noop,          16u), reinterpret_cast<void*>(&mock_vfn_ret0));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kVfnRetSelfNoop,       16u), reinterpret_cast<void*>(&mock_vfn_ret_self));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kModReserveIds,        16u), reinterpret_cast<void*>(&mock_reserve_ids));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kModReserveVals,       16u), reinterpret_cast<void*>(&mock_reserve_vals));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kModReserveChildren,   16u), reinterpret_cast<void*>(&mock_reserve_children));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kModAddModifier,       16u), reinterpret_cast<void*>(&e2e_mod_add_mod));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kModNodeRegParentChild,16u), reinterpret_cast<void*>(&e2e_reg_parent_child));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kModNodeEnsureUpdated, 16u), reinterpret_cast<void*>(&e2e_ensure_updated));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kModNodeMarkDirty,     16u), reinterpret_cast<void*>(&e2e_mod_mark_dirty));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kPooledModAddRef,      16u), reinterpret_cast<void*>(&mock_pooled_mod_addref));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kPooledModRelease,     16u), reinterpret_cast<void*>(&e2e_pooled_mod_release));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kLabelReleaseStr,      16u), reinterpret_cast<void*>(&mock_label_rel_str));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kLabelAddRef,          16u), reinterpret_cast<void*>(&mock_label_addref));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kLabelReleaseSimple64, 16u), reinterpret_cast<void*>(&mock_label_rel_simple64));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kAlignedDeleteSized,   16u), reinterpret_cast<void*>(&mock_aligned_delete));
    write_abs_jmp12(commit_rva(mts::s7_popmod_rva::kAlignedMallocWrap,    16u), reinterpret_cast<void*>(&mock_aligned_malloc));

    // Commit .rdata pooled CModifier vtable & empty_str sentinel & globals
    uint8_t* vt_pooled = commit_rva(mts::s7_popmod_rva::kVtablePooledMod, 256u);
    *reinterpret_cast<void**>(vt_pooled + 10u * 8u) = base + mts::s7_popmod_rva::kPooledModAddRef;
    *reinterpret_cast<void**>(vt_pooled + 11u * 8u) = base + mts::s7_popmod_rva::kPooledModRelease;
    env.host.vtable_pooled_mod = reinterpret_cast<uintptr_t>(vt_pooled);

    uint8_t* empty_obj = commit_rva(mts::s7_popmod_rva::kEmptyStrObj, 64u);
    void* empty_vt_ptrs[6] = {
        base + mts::s7_popmod_rva::kVfnRet0Noop,
        base + mts::s7_popmod_rva::kVfnRetSelfNoop,
        nullptr, nullptr, nullptr, nullptr
    };
    *reinterpret_cast<void***>(empty_obj) = empty_vt_ptrs;
    env.host.empty_str_obj = empty_obj;

    *reinterpret_cast<const uint8_t**>(commit_rva(mts::s7_popmod_rva::kModDefsTablePtr, 8u)) = env.defs.data();
    std::vector<uint8_t> fake_mgr(0xA00u, 0u);
    fake_mgr[mts::s7_popmod_rva::kModMgrTrackDirtyOff] = 1u; // active dirty tracking!
    *reinterpret_cast<uint8_t**>(commit_rva(mts::s7_popmod_rva::kModNodeManagerPtr, 8u)) = fake_mgr.data();

    // Commit exact Stellaris v4.6.2 prologues + callable bodies at 0x002d87c0, 0x002d8ff0, 0x006ebec0
    {
        uint8_t* p_clone = commit_rva(mts::s7_popmod_rva::kModCloneBlock, 64u);
        static constexpr uint8_t kCloneStub[43] = {
            0x48,0x89,0x5c,0x24,0x10, 0x48,0x89,0x74,0x24,0x18, 0x57, 0x48,0x83,0xec,0x30,
            0x48,0xB8, 0,0,0,0,0,0,0,0, 0xFF,0xD0,
            0x48,0x8B,0x74,0x24,0x50, 0x48,0x8B,0x5C,0x24,0x48, 0x48,0x83,0xC4,0x30, 0x5F, 0xC3
        };
        std::memcpy(p_clone, kCloneStub, sizeof(kCloneStub));
        const uint64_t fn = reinterpret_cast<uint64_t>(&e2e_vanilla_ref_clone);
        std::memcpy(p_clone + 17u, &fn, 8u);
    }
    {
        uint8_t* p_rel = commit_rva(mts::s7_popmod_rva::kModChildrenRelease, 64u);
        static constexpr uint8_t kRelStub[53] = {
            0x48,0x89,0x5c,0x24,0x08, 0x48,0x89,0x6c,0x24,0x10, 0x48,0x89,0x74,0x24,0x18, 0x57, 0x48,0x83,0xec,0x20,
            0x48,0xB8, 0,0,0,0,0,0,0,0, 0xFF,0xD0,
            0x48,0x8B,0x5C,0x24,0x30, 0x48,0x8B,0x6C,0x24,0x38, 0x48,0x8B,0x74,0x24,0x40,
            0x48,0x83,0xC4,0x20, 0x5F, 0xC3
        };
        std::memcpy(p_rel, kRelStub, sizeof(kRelStub));
        const uint64_t fn = reinterpret_cast<uint64_t>(&e2e_vanilla_ref_release);
        std::memcpy(p_rel + 22u, &fn, 8u);
    }
    {
        uint8_t* p_add = commit_rva(mts::s7_popmod_rva::kModNodeAddChildEntry, 96u);
        static constexpr uint8_t kAddStub[] = {
            0x48,0x89,0x6C,0x24,0x18, 0x56,0x57,0x41,0x56, 0x48,0x83,0xEC,0x40, 0x48,0x8B,0xF1,
            0x48,0x89,0x5C,0x24,0x60, 0x48,0x8B,0xCA, 0x4C,0x89,0x7C,0x24,0x68,
            0x48,0x8B,0x5C,0x24,0x60, 0x4C,0x8B,0x7C,0x24,0x68,
            0x48,0x8B,0x6C,0x24,0x70, 0x48,0x83,0xC4,0x40,
            0x41,0x5E, 0x5F, 0x5E, 0xC3
        };
        std::memcpy(p_add, kAddStub, sizeof(kAddStub));
    }
    FlushInstructionCache(GetCurrentProcess(), nullptr, 0);

    // Enable MTS_OPT_S7_POPMOD=1 + MTS_S7_POPMOD_VERIFY=1 and install all 3 real detours!
    SetEnvironmentVariableW(L"MTS_OPT_S7_POPMOD",        L"1");
    SetEnvironmentVariableW(L"MTS_S7_POPMOD_VERIFY",     L"1");

    mts::MtContext ctx{};
    ctx.exe_base = reinterpret_cast<uintptr_t>(base);
    const mts::OptModuleResult res = mts::init_opt_s7_popmod(ctx);
    check(res.enabled && res.installed && res.hooks_ok == 3u && res.hooks_failed == 0u,
          "init_opt_s7_popmod installed all 3 detours (S7D1, S7D2, S7D3) with VERIFY=1");

    const mts::S7PopModStatsSnapshot pre_stats = mts::get_opt_s7_popmod_stats();

    // 1. Call live detoured S7D1 (0x002d87c0) + live detoured S7D2 (0x002d8ff0)
    using CloneFn   = void* (__fastcall*)(const void*, void*);
    using ReleaseFn = void  (__fastcall*)(void*, void*);
    using AddNodeFn = void  (__fastcall*)(void*, void*, int64_t, uint32_t);

    auto fn_clone   = reinterpret_cast<CloneFn>(base + mts::s7_popmod_rva::kModCloneBlock);
    auto fn_release = reinterpret_cast<ReleaseFn>(base + mts::s7_popmod_rva::kModChildrenRelease);
    auto fn_addnode = reinterpret_cast<AddNodeFn>(base + mts::s7_popmod_rva::kModNodeAddChildEntry);

    alignas(64) uint8_t src_mod[256];
    const mts::S7ModEntry16 kEnt[3] = { { 100000LL, 3, 0 }, { 200000LL, 7, 0 }, { -50000LL, 11, 0 } };
    env.init_static_mod(src_mod, env.vt_static_mod, empty_obj, kEnt, 3);

    mts::S7ModFreelist fl{ nullptr, nullptr, nullptr };
    void* cblk = fn_clone(src_mod, &fl);
    check(cblk != nullptr && *reinterpret_cast<int32_t*>(static_cast<uint8_t*>(cblk) + 0x1cu) == 2,
          "live detoured S7D1 (0x002d87c0) cloned modifier & passed shadow verifier");

    alignas(16) uint8_t ch_arr[24] = {};
    mts::S7ModChild32 one_child{ cblk, 100000LL, empty_obj, 0xFFFFFFFFu, 0u, {0,0,0} };
    *reinterpret_cast<mts::S7ModChild32**>(ch_arr + 0x08u) = &one_child;
    *reinterpret_cast<int32_t*>(ch_arr + 0x10u)            = 1;
    *reinterpret_cast<int32_t*>(ch_arr + 0x14u)            = 1;
    fn_release(ch_arr, &fl);
    check(*reinterpret_cast<int32_t*>(ch_arr + 0x14u) == 0 && fl.head != nullptr,
          "live detoured S7D2 (0x002d8ff0) released child onto freelist & passed shadow verifier");

    // 2. Call live detoured S7D3 (0x006ebec0 -> +0x10 0x006ebed0) for BOTH leaf dst and non-leaf dst!
    std::vector<uint8_t> src_node(0x180u, 0u);
    std::vector<uint8_t> dst_leaf(0x180u, 0u);
    std::vector<uint8_t> dst_nonleaf(0x180u, 0u);
    int32_t src_node_ids[4] = { 1, 2, 4, 8 };
    *reinterpret_cast<int32_t**>(src_node.data() + 0x60u) = src_node_ids;
    *reinterpret_cast<int32_t*>(src_node.data() + 0x6cu)  = 4;

    *reinterpret_cast<uint32_t*>(dst_leaf.data() + 0xfcu)    = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(dst_leaf.data() + 0x138u)   = 0u; // leaf CPopGroup node!

    *reinterpret_cast<uint32_t*>(dst_nonleaf.data() + 0xfcu)  = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(dst_nonleaf.data() + 0x138u) = 3u; // non-leaf Planet node!

    g_e2e_ensure_calls = g_e2e_addmod_calls = g_e2e_markdirty_calls = g_e2e_regparent_calls = 0;
    fn_addnode(dst_leaf.data(), src_node.data(), 100000LL, 0xFFFFFFFFu);
    check(g_e2e_ensure_calls == 1u && g_e2e_addmod_calls == 1u &&
          g_e2e_markdirty_calls == 0u && g_e2e_regparent_calls == 1u,
          "live detoured S7D3 skipped MarkDirtyChildren on leaf dst node");

    fn_addnode(dst_nonleaf.data(), src_node.data(), 100000LL, 0xFFFFFFFFu);
    const uint32_t exp_mask = mts::s7_scan_mod_cat_mask_vanilla(src_node_ids, 4, env.defs.data());
    check(g_e2e_ensure_calls == 2u && g_e2e_addmod_calls == 2u &&
          g_e2e_markdirty_calls == 1u && g_e2e_last_dirty_mask == exp_mask &&
          g_e2e_regparent_calls == 2u,
          "live detoured S7D3 propagated exact cached OR category mask on non-leaf dst node");

    const mts::S7PopModStatsSnapshot post_stats = mts::get_opt_s7_popmod_stats();
    check((post_stats.verify_checks - pre_stats.verify_checks) >= 4u &&
          post_stats.verify_mismatches == 0u,
          "MTS_S7_POPMOD_VERIFY=1 executed live shadow checks across S7D1/S7D2/S7D3 with 0 mismatches");

    // Clean up freelist blocks, detours, module state, env vars, and sparse VirtualAlloc
    drain_mock_freelist(env.host, fl);
    mts::mts_uninstall_all_detours();
    mts::shutdown_opt_s7_popmod(false);
    SetEnvironmentVariableW(L"MTS_OPT_S7_POPMOD",    nullptr);
    SetEnvironmentVariableW(L"MTS_S7_POPMOD_VERIFY", nullptr);
    VirtualFree(base, 0, MEM_RELEASE);
    g_e2e_env = nullptr;
}

} // namespace

int main() {
    std::printf("=== Stage 7D (opt_s7_popmod) Unit & Live-PE64 Verification Suite ===\n");
    test_verify_table_and_live_pe64();
    test_avx2_zero_and_ids_equal();
    test_cat_mask_cache_and_dirty_algebra();
    test_clone_release_and_bug1_foreign_vtables();
    test_live_6ebed0_near_exec_thunk_abi();
    test_multithreaded_12worker_stress_and_lifecycle();
    test_end_to_end_init_and_shadow_verifier();

    std::printf("=== Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
