#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "hook.h"
#include "opt_s7m_army.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <random>
#include <string>
#include <thread>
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
// Synthetic CPdxString / CPersistentName Builder Helpers (RAII Heap-Safe)
// ============================================================================

struct OwnedPnameNode {
    mts::s7m::S7mPersistentName                  node   = {};
    std::string                                  key_backing;
    std::vector<std::string>                     param_key_backing;
    std::vector<mts::s7m::S7mPersistentNameParam> params;
    std::vector<std::unique_ptr<OwnedPnameNode>> children;

    static void assign_pdx_str(mts::s7m::S7mPdxString& dst, std::string& backing, const std::string& val) {
        dst.alloc_tag    = 0;
        dst.pad0         = 0;
        dst.custom_alloc = nullptr;
        std::memset(dst.sso_buf, 0, sizeof(dst.sso_buf));
        backing = val;
        dst.size = backing.size();
        if (backing.size() < 16u) {
            std::memcpy(dst.sso_buf, backing.c_str(), backing.size() + 1u);
            dst.cap = 0x0fu;
        } else {
            dst.heap_ptr = backing.data();
            dst.cap      = backing.size() | 0x0fu;
        }
    }

    static std::unique_ptr<OwnedPnameNode> make_leaf(const std::string& k, uint8_t literal = 0) {
        auto p = std::make_unique<OwnedPnameNode>();
        assign_pdx_str(p->node.key, p->key_backing, k);
        p->node.is_literal  = literal;
        p->node.params_data = nullptr;
        p->node.params_cap  = 0;
        p->node.params_size = 0;
        return p;
    }

    void add_param(const std::string& pkey, std::unique_ptr<OwnedPnameNode> child) {
        param_key_backing.push_back(pkey);
        children.push_back(std::move(child));
        rebuild_params();
    }

    void rebuild_params() {
        params.resize(param_key_backing.size());
        for (size_t i = 0; i < param_key_backing.size(); ++i) {
            mts::s7m::S7mPersistentNameParam& prm = params[i];
            prm.vtable = nullptr;
            prm.param_key.alloc_tag    = 0;
            prm.param_key.pad0         = 0;
            prm.param_key.custom_alloc = nullptr;
            std::memset(prm.param_key.sso_buf, 0, sizeof(prm.param_key.sso_buf));
            std::string& bk = param_key_backing[i];
            prm.param_key.size = bk.size();
            if (bk.size() < 16u) {
                std::memcpy(prm.param_key.sso_buf, bk.c_str(), bk.size() + 1u);
                prm.param_key.cap = 0x0fu;
            } else {
                prm.param_key.heap_ptr = bk.data();
                prm.param_key.cap      = bk.size() | 0x0fu;
            }
            prm.param_val = children[i] ? &children[i]->node : nullptr;
        }
        node.params_data = params.empty() ? nullptr : params.data();
        node.params_cap  = static_cast<int32_t>(params.size());
        node.params_size = static_cast<int32_t>(params.size());
    }

    static std::unique_ptr<OwnedPnameNode> make_seq(
        const std::string& fmt_str,
        const std::string& num_str,
        uint8_t            top_lit = 0,
        uint8_t            fmt_lit = 0,
        uint8_t            num_lit = 0)
    {
        auto root = make_leaf("%SEQ%", top_lit);
        root->param_key_backing.reserve(2);
        root->children.reserve(2);
        root->add_param("fmt", make_leaf(fmt_str, fmt_lit));
        root->add_param("num", make_leaf(num_str, num_lit));
        return root;
    }
};

// ============================================================================
// Reference Vanilla Simulators (Verbatim Mirrors of Disassembled Stellaris Code)
// ============================================================================

// Verbatim multi-pass reference of 0x003ebe80 + 0x003e83d0
std::string ref_vanilla_serialize_pname(const mts::s7m::S7mPersistentName* p);

std::string ref_vanilla_serialize_param(const mts::s7m::S7mPersistentNameParam& prm) {
    std::string s1(prm.param_key.c_str()); // strlen semantics (0x003ee410)
    s1.push_back('\x07');
    std::string s2 = s1 + "(";
    if (prm.param_val != nullptr) {
        std::string child = ref_vanilla_serialize_pname(prm.param_val);
        std::string s3    = s2 + child;
        s3.push_back('\x07');
        return s3 + ")";
    } else {
        s2.push_back('\x07');
        return s2 + ")";
    }
}

std::string ref_vanilla_serialize_pname(const mts::s7m::S7mPersistentName* p) {
    std::string out(p->key.c_str()); // strlen semantics (0x003ebedf..0x003ebef3)
    for (int32_t i = 0; i < p->params_size; ++i) {
        out.push_back('\x07');
        out += ref_vanilla_serialize_param(p->params_data[i]);
    }
    return out;
}

// Verbatim structural equality reference of 0x003e92a0 for non-literal CPersistentNames
bool ref_vanilla_pname_equals_nonlit(
    const mts::s7m::S7mPersistentName* a,
    const mts::s7m::S7mPersistentName* b)
{
    if (a->key.size != b->key.size) return false;
    if (std::memcmp(a->key.c_str(), b->key.c_str(), static_cast<size_t>(a->key.size)) != 0) return false;
    if (a->params_size != b->params_size) return false;
    for (int32_t i = 0; i < a->params_size; ++i) {
        const auto& pa = a->params_data[i];
        const auto& pb = b->params_data[i];
        if (pa.param_key.size != pb.param_key.size) return false;
        if (std::memcmp(pa.param_key.c_str(), pb.param_key.c_str(),
                        static_cast<size_t>(pa.param_key.size)) != 0) {
            return false;
        }
        if ((pa.param_val == nullptr) != (pb.param_val == nullptr)) return false;
        if (pa.param_val && !ref_vanilla_pname_equals_nonlit(pa.param_val, pb.param_val)) {
            return false;
        }
    }
    return true;
}

// Verbatim O(N_armies + 999 * N_armies) reference of 0x0050dea0 for non-literal armies
int32_t ref_vanilla_0x0050dea0_ordinal(
    const std::vector<const mts::s7m::S7mPersistentName*>& armies,
    const std::string&                                     fmt_str)
{
    std::vector<uint32_t> hashes(armies.size());
    for (size_t i = 0; i < armies.size(); ++i) {
        std::string s = ref_vanilla_serialize_pname(armies[i]);
        hashes[i]     = mts::s7m::s7m4_pdx_murmur3_32(0u, s.data(), static_cast<uint32_t>(s.size()));
    }

    for (int32_t ord = 1; ord <= 999; ++ord) {
        auto cand = OwnedPnameNode::make_seq(fmt_str, std::to_string(ord));
        std::string cs = ref_vanilla_serialize_pname(&cand->node);
        const uint32_t ch = mts::s7m::s7m4_pdx_murmur3_32(
            0u, cs.data(), static_cast<uint32_t>(cs.size()));

        bool collided = false;
        for (size_t i = 0; i < armies.size(); ++i) {
            if (hashes[i] == ch && ref_vanilla_pname_equals_nonlit(&cand->node, armies[i])) {
                collided = true;
                break;
            }
        }
        if (!collided) {
            return ord;
        }
    }
    return 0; // >999 random fallback
}

struct SimPopGroup {
    uint32_t    species_id;
    bool        can_spawn_rule;
    const void* best_army_type;
    bool        army_type_valid;
    int32_t     pop_size;
};

struct VanillaS7m3Outcome {
    uint32_t tbk_kills    = 0;
    uint32_t spawned_cnt  = 0;
    std::vector<mts::s7m::S7mArmyWeightBucket> selected;
};

// Verbatim per-pop-group reference of 0x00a55c10 Steps A..E
VanillaS7m3Outcome ref_vanilla_s7m3_simulate(
    int32_t                                               quota,
    const std::vector<SimPopGroup>&                       pop_groups,
    const std::vector<mts::s7m::S7mExistingArmySlot>&     existing_armies,
    bool                                                  can_spawn)
{
    VanillaS7m3Outcome out;
    if (quota <= 0) {
        out.tbk_kills = static_cast<uint32_t>(existing_armies.size());
        return out;
    }

    std::vector<mts::s7m::S7mArmyWeightBucket> buckets;
    int32_t total_weight = 0;
    for (const SimPopGroup& pg : pop_groups) {
        if (!pg.can_spawn_rule || !pg.army_type_valid) continue;
        bool found = false;
        for (auto& b : buckets) {
            if (b.army_type == pg.best_army_type && b.species_id == pg.species_id) {
                b.weight     = static_cast<int32_t>(static_cast<uint32_t>(b.weight) + static_cast<uint32_t>(pg.pop_size));
                found        = true;
                break;
            }
        }
        if (!found) {
            buckets.push_back(mts::s7m::S7mArmyWeightBucket{ pg.pop_size, pg.best_army_type, pg.species_id });
        }
        total_weight = static_cast<int32_t>(static_cast<uint32_t>(total_weight) + static_cast<uint32_t>(pg.pop_size));
    }

    const int32_t step = total_weight / quota;
    for (int32_t r = quota; r > 0; --r) {
        mts::s7m::S7mArmyWeightBucket* best = nullptr;
        for (auto& b : buckets) {
            if (!best || best->weight < b.weight) {
                best = &b;
            }
        }
        if (best && best->weight > 0) {
            out.selected.push_back(*best);
            best->weight = (best->weight > step) ? (best->weight - step) : 0;
        }
    }

    std::vector<mts::s7m::S7mArmyWeightBucket> work_slots = out.selected;
    bool killed_one = false;
    for (const auto& ex : existing_armies) {
        bool matched = false;
        for (auto& sl : work_slots) {
            if (sl.weight > 0 && sl.army_type == ex.army_type && sl.species_id == ex.species_id) {
                sl.weight = 0;
                matched   = true;
                break;
            }
        }
        if (!matched && !killed_one) {
            ++out.tbk_kills;
            killed_one = true;
        }
    }

    if (can_spawn) {
        for (const auto& sl : work_slots) {
            if (sl.weight > 0) {
                ++out.spawned_cnt;
            }
        }
    }
    return out;
}

// ============================================================================
// Test 1: Verify Table, Exclusive RVA Bounds, Live PE64 .pdata + PIC Murmur3
// ============================================================================

bool is_v462_pe_file(const wchar_t* path) {
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    uint8_t hdr[2048] = {};
    DWORD rd = 0;
    bool match = false;
    if (ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && dos->e_lfanew + 264 < 2048) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
            match = (nt->Signature == IMAGE_NT_SIGNATURE &&
                     nt->FileHeader.TimeDateStamp == 0x6B12A621u);
        }
    }
    CloseHandle(hf);
    return match;
}

std::wstring discover_local_v462_exe() {
    wchar_t env_buf[MAX_PATH * 2] = {};
    const wchar_t* env_vars[] = { L"STELLARIS_V462_EXE", L"STELLARIS_EXE" };
    for (const wchar_t* ev : env_vars) {
        DWORD n = GetEnvironmentVariableW(ev, env_buf, static_cast<DWORD>(sizeof(env_buf) / sizeof(wchar_t)));
        if (n > 0 && n < (sizeof(env_buf) / sizeof(wchar_t))) {
            if (is_v462_pe_file(env_buf)) {
                return std::wstring(env_buf);
            }
        }
    }

    const wchar_t drives[] = { L'D', L'C', L'E', L'F', L'G', L'H' };
    const wchar_t* suffixes[] = {
        L":\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L":\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
        L":\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L":\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    for (wchar_t d : drives) {
        for (const wchar_t* sfx : suffixes) {
            std::wstring cand(1, d);
            cand += sfx;
            if (is_v462_pe_file(cand.c_str())) {
                return cand;
            }
        }
    }
    return {};
}

bool rva_to_file_offset(
    const IMAGE_SECTION_HEADER* secs,
    WORD                        nsec,
    uint32_t                    rva,
    uint32_t                    span,
    uint32_t*                   out_foff)
{
    for (WORD s = 0; s < nsec; ++s) {
        const uint32_t va = secs[s].VirtualAddress;
        const uint32_t sz = secs[s].SizeOfRawData;
        if (rva >= va && rva + span <= va + sz) {
            *out_foff = secs[s].PointerToRawData + (rva - va);
            return true;
        }
    }
    return false;
}

void test_verify_table_and_live_pe64() {
    const mts::s7m::S7mArmyVerifyEntry* entries = nullptr;
    const size_t n = mts::s7m::get_s7m_army_verify_table(&entries);
    check(n == 3u && entries != nullptr, "verify_table has 3 entries (S7M3, S7M4a, S7M4b)");

    const uint32_t kAllowedExclusiveRvas[] = {
        0x00a55c10u, 0x00a56528u, 0x00a565a0u,
        0x00306ce0u, 0x0050dea0u, 0x003ebe80u, 0x003e83d0u
    };

    for (size_t i = 0; i < n; ++i) {
        check(entries[i].name != nullptr &&
              entries[i].rva >= 0x1000u &&
              entries[i].expected_bytes != nullptr &&
              entries[i].len == 12u &&
              !entries[i].is_code_patch,
              "verify_table entry well-formed");

        bool in_exclusive_set = false;
        for (uint32_t allowed : kAllowedExclusiveRvas) {
            if (entries[i].rva == allowed) {
                in_exclusive_set = true;
                break;
            }
        }
        check(in_exclusive_set, "hooked RVA strictly inside Slice 2 exclusive RVA set");

        for (size_t j = i + 1; j < n; ++j) {
            const bool disjoint = (entries[i].rva + 14u <= entries[j].rva) ||
                                  (entries[j].rva + 14u <= entries[i].rva);
            check(disjoint, "verify_table entries have zero RVA / 14B byte-range overlap");
        }
    }

    const std::wstring exe_path = discover_local_v462_exe();
    if (exe_path.empty()) {
        std::printf("[SKIP] Local Stellaris v4.6.2 stellaris.exe not found; skipping live PE64 & PIC checks.\n");
        return;
    }

    HANDLE hf = CreateFileW(exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("[SKIP] Could not open local stellaris.exe; skipping live PE64 checks.\n");
        return;
    }

    uint8_t hdr[4096] = {};
    DWORD rd = 0;
    if (ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && dos->e_lfanew + 264 < 4096) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE &&
                nt->FileHeader.TimeDateStamp == 0x6B12A621u) {
                const auto* secs = IMAGE_FIRST_SECTION(nt);
                const WORD  nsec = nt->FileHeader.NumberOfSections;

                // Load .pdata RUNTIME_FUNCTION table to verify every detour lands on BeginAddress
                const auto& exc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
                std::vector<uint32_t> pdata_begins;
                uint32_t pdata_foff = 0;
                if (exc_dir.VirtualAddress != 0 && exc_dir.Size >= 12u &&
                    rva_to_file_offset(secs, nsec, exc_dir.VirtualAddress, exc_dir.Size, &pdata_foff)) {
                    std::vector<uint8_t> raw_pdata(exc_dir.Size);
                    LARGE_INTEGER ppos{};
                    ppos.QuadPart = pdata_foff;
                    DWORD prd = 0;
                    if (SetFilePointerEx(hf, ppos, nullptr, FILE_BEGIN) &&
                        ReadFile(hf, raw_pdata.data(), exc_dir.Size, &prd, nullptr) &&
                        prd == exc_dir.Size) {
                        pdata_begins.reserve(exc_dir.Size / 12u);
                        for (uint32_t off = 0; off + 12u <= exc_dir.Size; off += 12u) {
                            uint32_t begin_rva = 0;
                            std::memcpy(&begin_rva, raw_pdata.data() + off, sizeof(uint32_t));
                            if (begin_rva != 0) {
                                pdata_begins.push_back(begin_rva);
                            }
                        }
                        std::sort(pdata_begins.begin(), pdata_begins.end());
                    }
                }
                check(!pdata_begins.empty(), "live PE64 .pdata exception table loaded");

                for (size_t i = 0; i < n; ++i) {
                    const bool is_pdata_entry = std::binary_search(
                        pdata_begins.begin(), pdata_begins.end(), entries[i].rva);
                    check(is_pdata_entry, "live PE64 detour lands on exact .pdata BeginAddress");

                    uint32_t foff = 0;
                    const bool mapped = rva_to_file_offset(secs, nsec, entries[i].rva, 32u, &foff);
                    uint8_t actual[32] = {};
                    LARGE_INTEGER pos{};
                    pos.QuadPart = foff;
                    DWORD nr = 0;
                    const bool ok_bytes = mapped &&
                        SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
                        ReadFile(hf, actual, 32u, &nr, nullptr) &&
                        nr == 32u &&
                        std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0;
                    check(ok_bytes, entries[i].name);

                    if (ok_bytes) {
                        uint32_t stolen5  = 0;
                        uint32_t stolen14 = 0;
                        bool dec_ok = true;
                        while (stolen14 < 14u) {
                            mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen14, 32u - stolen14);
                            if (!d.valid || d.is_short_br || d.is_ret) {
                                dec_ok = false;
                                break;
                            }
                            if (stolen5 < 5u) {
                                stolen5 += d.len;
                            }
                            stolen14 += d.len;
                        }
                        check(dec_ok && stolen5 >= 5u && stolen14 >= 14u,
                              "live PE64 stolen prologue instructions decode cleanly (5B & 14B)");
                    }
                }

                // Real-code PIC cross-check of s7m4_pdx_murmur3_32 against stellaris.exe 0x01d066b0..0x01d068d6
                constexpr uint32_t kPicBaseRva = 0x01d066b0u;
                constexpr uint32_t kPicEntryOff = 0x01d06850u - kPicBaseRva; // +0x1a0
                constexpr uint32_t kPicSpan = 0x01d068d6u - kPicBaseRva;     // 0x226 bytes
                uint32_t pic_foff = 0;
                if (rva_to_file_offset(secs, nsec, kPicBaseRva, kPicSpan, &pic_foff)) {
                    void* exec_mem = VirtualAlloc(nullptr, 4096u, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                    if (exec_mem) {
                        std::memset(exec_mem, 0xCC, 4096u);
                        LARGE_INTEGER pos{};
                        pos.QuadPart = pic_foff;
                        DWORD nr = 0;
                        if (SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
                            ReadFile(hf, exec_mem, kPicSpan, &nr, nullptr) &&
                            nr == kPicSpan) {
                            FlushInstructionCache(GetCurrentProcess(), exec_mem, kPicSpan);
                            using RealMurmur3Fn = uint32_t (__fastcall*)(uint32_t seed, const char* data, uint32_t len);
                            const auto real_fn = reinterpret_cast<RealMurmur3Fn>(
                                static_cast<uint8_t*>(exec_mem) + kPicEntryOff);

                            std::mt19937 rng(0x57A6E7A2u);
                            bool all_match = true;
                            for (uint32_t len = 0; len <= 192u; ++len) {
                                std::string buf(len, '\0');
                                for (uint32_t k = 0; k < len; ++k) {
                                    buf[k] = static_cast<char>(rng() & 0xFFu);
                                }
                                const uint32_t seeds[] = { 0u, 1u, 0x9747b28cu, 0xdeadbeefu };
                                for (uint32_t sd : seeds) {
                                    const uint32_t hw  = real_fn(sd, buf.data(), len);
                                    const uint32_t cpp = mts::s7m::s7m4_pdx_murmur3_32(sd, buf.data(), len);
                                    if (hw != cpp) {
                                        all_match = false;
                                        break;
                                    }
                                }
                                if (!all_match) break;
                            }
                            check(all_match, "real stellaris.exe 0x01d06850 PIC execution matches s7m4_pdx_murmur3_32 (772 vectors)");
                        }
                        VirtualFree(exec_mem, 0, MEM_RELEASE);
                    }
                }
            } else {
                std::printf("[SKIP] Local stellaris.exe has non-v4.6.2 TimeDateStamp (0x%08x).\n",
                            nt->FileHeader.TimeDateStamp);
            }
        }
    }
    CloseHandle(hf);
}

// ============================================================================
// Test 2: Exact CFixedPoint (x100000) Overflow-Safe Multiply
// ============================================================================

int64_t ref_asm_0x00ef83b2_mul(int64_t rdi, int64_t r9) {
    if ((static_cast<uint64_t>(rdi) + 0xB504F333ULL) <= 0x16A09E666ULL &&
        (static_cast<uint64_t>(r9)  + 0xB504F333ULL) <= 0x16A09E666ULL) {
        return (rdi * r9) / 100000LL;
    }
    int64_t r8 = r9;
    if (r9 < rdi) r8 = rdi;
    if (r9 > rdi) r9 = rdi;
    int64_t rcx = r8 / 100000LL;
    r8 -= rcx * 100000LL;
    return (r8 * r9) / 100000LL + (rcx * r9);
}

void test_fixed_mul_exact() {
    check(mts::s7m::s7m_fixed_mul_exact(125000LL, 100000LL) == 125000LL, "fixed_mul 1.25 * 1.0");
    check(mts::s7m::s7m_fixed_mul_exact(175000LL, 10000000LL) == 17500000LL, "fixed_mul 1.75 * 100.0 (undead)");
    check(mts::s7m::s7m_fixed_mul_exact(125000LL, 200000LL) == 250000LL, "fixed_mul 1.25 * 2.0 (shroud_forged)");
    check(mts::s7m::s7m_fixed_mul_exact(0LL, 999999999999LL) == 0LL, "fixed_mul zero");
    check(mts::s7m::s7m_fixed_mul_exact(-250000LL, 300000LL) == -750000LL, "fixed_mul negative");

    const int64_t edge_vals[] = {
        0LL, 1LL, -1LL, 100000LL, -100000LL, 125000LL, 10000000LL,
        3037000498LL, 3037000499LL, 3037000500LL, 3037000501LL,
        -3037000498LL, -3037000499LL, -3037000500LL, -3037000501LL,
        100000000000LL, -100000000000LL, 9876543210123LL, -4567890123456LL
    };
    bool ok = true;
    for (int64_t a : edge_vals) {
        for (int64_t b : edge_vals) {
            // Avoid overflow in (rcx * r9) when both |a| and |b| are 10^13
            if ((a > 500000000000LL || a < -500000000000LL) &&
                (b > 500000000000LL || b < -500000000000LL)) {
                continue;
            }
            if (mts::s7m::s7m_fixed_mul_exact(a, b) != ref_asm_0x00ef83b2_mul(a, b)) {
                ok = false;
                break;
            }
        }
    }
    check(ok, "s7m_fixed_mul_exact bit-identical to 0x00ef83b2..0x00ef8450 across fast/overflow boundary");
}

// ============================================================================
// Test 3: S7M3 Proportional Quota & Species-Deduplicated Steady-State Parity
// ============================================================================

void test_s7m3_quota_and_steady_state() {
    const void* const kTypeDef    = reinterpret_cast<const void*>(static_cast<uintptr_t>(0x10010u));
    const void* const kTypeRobot  = reinterpret_cast<const void*>(static_cast<uintptr_t>(0x10020u));
    const void* const kTypeUndead = reinterpret_cast<const void*>(static_cast<uintptr_t>(0x10030u));
    const void* const kTypes[3]   = { kTypeDef, kTypeRobot, kTypeUndead };

    // Deterministic hand-crafted scenarios
    {
        // Scenario A: 700 Humans + 300 Robots, quota = 4 -> step = 250
        // Pick 1: Human(700->450), Pick 2: Human(450->200), Pick 3: Robot(300->50), Pick 4: Human(200->0)
        // Expected multiset: 3 Humans, 1 Robot
        mts::s7m::S7mArmyWeightBucket buckets[2] = {
            { 700, kTypeDef,   1u },
            { 300, kTypeRobot, 2u },
        };
        mts::s7m::S7mArmyWeightBucket selected[4] = {};
        const size_t nsel = mts::s7m::s7m3_select_quota_slots(buckets, 2u, 1000, 4, selected);
        check(nsel == 4u, "S7M3 700/300 quota=4 selects 4 slots");

        // Exact peaceful garrison (shuffled order: Robot, Human, Human, Human) -> steady state!
        mts::s7m::S7mExistingArmySlot garrison_ok[4] = {
            { kTypeRobot, 2u }, { kTypeDef, 1u }, { kTypeDef, 1u }, { kTypeDef, 1u }
        };
        mts::s7m::S7mArmyWeightBucket work1[4];
        std::memcpy(work1, selected, sizeof(selected));
        check(mts::s7m::s7m3_is_garrison_steady_state(work1, nsel, garrison_ok, 4u, true),
              "S7M3 exact matching peaceful garrison recognized as steady-state");

        // Missing 1 army when can_spawn=true -> NOT steady state (must spawn!)
        std::memcpy(work1, selected, sizeof(selected));
        check(!mts::s7m::s7m3_is_garrison_steady_state(work1, nsel, garrison_ok, 3u, true),
              "S7M3 under-strength garrison with can_spawn=true delegates to Vanilla spawn");

        // Missing 1 army when can_spawn=false (e.g. under orbital bombardment) -> IS steady state!
        std::memcpy(work1, selected, sizeof(selected));
        check(mts::s7m::s7m3_is_garrison_steady_state(work1, nsel, garrison_ok, 3u, false),
              "S7M3 under-strength valid garrison with can_spawn=false recognized as steady-state");

        // Wrong species / wrong army type (e.g. Psi Corps / Dread Encampment just finished!) -> NOT steady state (TBK!)
        mts::s7m::S7mExistingArmySlot garrison_wrong[4] = {
            { kTypeRobot, 2u }, { kTypeRobot, 2u }, { kTypeDef, 1u }, { kTypeDef, 1u }
        };
        std::memcpy(work1, selected, sizeof(selected));
        check(!mts::s7m::s7m3_is_garrison_steady_state(work1, nsel, garrison_wrong, 4u, false),
              "S7M3 mismatched garrison species/type delegates to Vanilla TBK even when can_spawn=false");
    }

    // 5,000 randomized fuzz colonies verifying species-dedup + quota + steady-state vs Vanilla per-PopGroup simulator
    std::mt19937 rng(0x5733BEEFu);
    bool all_quota_parity  = true;
    bool all_steady_parity = true;
    uint32_t steady_true_count  = 0;
    uint32_t steady_false_count = 0;

    for (int iter = 0; iter < 5000; ++iter) {
        const int32_t quota = static_cast<int32_t>(rng() % 14u) + 1;
        const size_t  n_sp  = (rng() % 6u) + 1u;

        // Per-species rule & army_type properties (invariant across pop_groups of that species on the colony)
        bool        sp_can_spawn[8] = {};
        const void* sp_army_type[8] = {};
        bool        sp_at_valid[8]  = {};
        for (size_t s = 0; s < n_sp; ++s) {
            sp_can_spawn[s] = (rng() % 4u) != 0u;
            sp_army_type[s] = kTypes[rng() % 3u];
            sp_at_valid[s]  = (rng() % 10u) != 0u;
        }

        const size_t n_pg = rng() % 32u;
        std::vector<SimPopGroup> pop_groups(n_pg);
        for (size_t i = 0; i < n_pg; ++i) {
            const uint32_t sp = static_cast<uint32_t>(rng() % n_sp);
            // Include 0-size pop groups to test first-encounter tie-break ordering!
            const int32_t psz = (rng() % 5u == 0u) ? 0 : static_cast<int32_t>((rng() % 600u) + 1u);
            pop_groups[i] = SimPopGroup{ sp, sp_can_spawn[sp], sp_army_type[sp], sp_at_valid[sp], psz };
        }

        // Fast S7M3 species-deduplicated bucketing
        struct SpAgg {
            uint32_t sp_id;
            int32_t  total_pop;
        };
        std::vector<SpAgg> unique_sp;
        for (const auto& pg : pop_groups) {
            bool seen = false;
            for (auto& u : unique_sp) {
                if (u.sp_id == pg.species_id) {
                    u.total_pop += pg.pop_size;
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                unique_sp.push_back(SpAgg{ pg.species_id, pg.pop_size });
            }
        }

        std::vector<mts::s7m::S7mArmyWeightBucket> fast_buckets;
        int32_t fast_total = 0;
        for (const auto& u : unique_sp) {
            if (!sp_can_spawn[u.sp_id] || !sp_at_valid[u.sp_id]) continue;
            bool merged = false;
            for (auto& b : fast_buckets) {
                if (b.army_type == sp_army_type[u.sp_id] && b.species_id == u.sp_id) {
                    b.weight += u.total_pop;
                    merged = true;
                    break;
                }
            }
            if (!merged) {
                fast_buckets.push_back(
                    mts::s7m::S7mArmyWeightBucket{ u.total_pop, sp_army_type[u.sp_id], u.sp_id });
            }
            fast_total += u.total_pop;
        }

        std::vector<mts::s7m::S7mArmyWeightBucket> fast_selected(static_cast<size_t>(quota));
        const size_t n_fast_sel = mts::s7m::s7m3_select_quota_slots(
            fast_buckets.data(), fast_buckets.size(), fast_total, quota, fast_selected.data());
        fast_selected.resize(n_fast_sel);

        // Generate existing garrison: half the time derive from selected (shuffled/truncated) so steady-state hits heavily
        std::vector<mts::s7m::S7mExistingArmySlot> existing;
        const bool can_spawn = (rng() & 1u) != 0u;
        if ((rng() & 1u) != 0u) {
            for (const auto& sl : fast_selected) {
                existing.push_back(mts::s7m::S7mExistingArmySlot{ sl.army_type, sl.species_id });
            }
            std::shuffle(existing.begin(), existing.end(), rng);
            if (!existing.empty() && (rng() % 3u == 0u)) {
                existing.pop_back();
            }
        } else {
            const size_t n_ex = rng() % 10u;
            for (size_t j = 0; j < n_ex; ++j) {
                existing.push_back(mts::s7m::S7mExistingArmySlot{
                    kTypes[rng() % 3u],
                    static_cast<uint32_t>(rng() % n_sp)
                });
            }
        }

        const VanillaS7m3Outcome ref_out = ref_vanilla_s7m3_simulate(quota, pop_groups, existing, can_spawn);
        if (ref_out.selected.size() != fast_selected.size()) {
            all_quota_parity = false;
            break;
        }
        for (size_t k = 0; k < n_fast_sel; ++k) {
            if (ref_out.selected[k].army_type != fast_selected[k].army_type ||
                ref_out.selected[k].species_id != fast_selected[k].species_id ||
                ref_out.selected[k].weight != fast_selected[k].weight) {
                all_quota_parity = false;
                break;
            }
        }

        std::vector<mts::s7m::S7mArmyWeightBucket> work = fast_selected;
        const bool fast_steady = mts::s7m::s7m3_is_garrison_steady_state(
            work.data(), work.size(), existing.data(), existing.size(), can_spawn);
        const bool ref_steady  = (ref_out.tbk_kills == 0u) && (ref_out.spawned_cnt == 0u);
        if (fast_steady != ref_steady) {
            all_steady_parity = false;
            break;
        }
        if (fast_steady) {
            ++steady_true_count;
        } else {
            ++steady_false_count;
        }
    }

    check(all_quota_parity, "S7M3 species-deduplicated quota selection 100% bit-identical to Vanilla across 5,000 fuzz colonies");
    check(all_steady_parity && steady_true_count > 1000u && steady_false_count > 1000u,
          "S7M3 steady-state detector matches (tbk==0 && spawn==0) 100% across 5,000 fuzz colonies");
}

// ============================================================================
// Test 4: S7M4b Single-Pass CPersistentName Serializer Parity
// ============================================================================

void verify_serializer_case(const mts::s7m::S7mPersistentName* p, const char* label) {
    const std::string expected = ref_vanilla_serialize_pname(p);
    std::vector<char> actual_vec;
    const bool ok = mts::s7m::s7m4_serialize_persistent_name(p, actual_vec);
    const std::string actual(actual_vec.begin(), actual_vec.end());
    check(ok && actual == expected, label);
}

void test_s7m4b_serializer() {
    auto empty_n = OwnedPnameNode::make_leaf("");
    verify_serializer_case(&empty_n->node, "S7M4b empty CPersistentName");

    auto sso_n = OwnedPnameNode::make_leaf("1st Guard");
    verify_serializer_case(&sso_n->node, "S7M4b SSO leaf CPersistentName");

    auto seq_n = OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", "42");
    verify_serializer_case(&seq_n->node, "S7M4b standard %SEQ% 2-param army name");

    std::vector<char> seq_bytes;
    mts::s7m::s7m4_serialize_persistent_name(&seq_n->node, seq_bytes);
    const std::string seq_str(seq_bytes.begin(), seq_bytes.end());
    check(seq_str == std::string("%SEQ%\x07" "fmt\x07(HUM1_DEFENSE_ARMY\x07)\x07" "num\x07(42\x07)"),
          "S7M4b exact %SEQ% wire grammar verified");

    // Null param_val case (0x003e8522 branch)
    auto null_param_n = OwnedPnameNode::make_leaf("KEY_WITH_NULL_ARG");
    null_param_n->add_param("empty_arg", nullptr);
    verify_serializer_case(&null_param_n->node, "S7M4b null param_val (\\x07key\\x07(\\x07)) branch");

    // Multi-level nested FALLBACK_ARMY_NAME_EXT + >512B heap sink transition
    auto ext_n = OwnedPnameNode::make_leaf("FALLBACK_ARMY_NAME_EXT");
    ext_n->add_param("PLANET", OwnedPnameNode::make_leaf(std::string(380, 'P') + "_Prime"));
    auto inner_army = OwnedPnameNode::make_leaf("FALLBACK_ARMY_NAME_INT");
    inner_army->add_param("num", OwnedPnameNode::make_leaf("8037"));
    inner_army->add_param("extra", OwnedPnameNode::make_leaf(std::string(320, 'X')));
    ext_n->add_param("ARMY", std::move(inner_army));
    verify_serializer_case(&ext_n->node, "S7M4b multi-level nested >700B stack->heap transition");

    // Depth > 32 cycle/overflow protection
    std::vector<std::unique_ptr<OwnedPnameNode>> chain;
    chain.push_back(OwnedPnameNode::make_leaf("L0"));
    for (int d = 1; d <= 36; ++d) {
        auto parent = OwnedPnameNode::make_leaf("L");
        parent->add_param("p", std::move(chain.back()));
        chain.back() = std::move(parent);
    }
    std::vector<char> deep_out;
    check(!mts::s7m::s7m4_serialize_persistent_name(&chain.back()->node, deep_out, 32),
          "S7M4b rejects pathological >32 nested tree cleanly");
}

// ============================================================================
// Test 5: S7M4a 1,024-Bit Ordinal Bitset, 8,037-Army Late-Game Save & Threads
// ============================================================================

void test_s7m4a_ordinal_bitset() {
    // Decimal parser edge cases
    check(mts::s7m::s7m4_parse_ordinal_1_to_999("", 0) == 0, "parse rejects empty");
    check(mts::s7m::s7m4_parse_ordinal_1_to_999("0", 1) == 0, "parse rejects 0");
    check(mts::s7m::s7m4_parse_ordinal_1_to_999("01", 2) == 0, "parse rejects leading zero 01");
    check(mts::s7m::s7m4_parse_ordinal_1_to_999("007", 3) == 0, "parse rejects leading zero 007");
    check(mts::s7m::s7m4_parse_ordinal_1_to_999("-5", 2) == 0, "parse rejects negative");
    check(mts::s7m::s7m4_parse_ordinal_1_to_999("12a", 3) == 0, "parse rejects non-digit");
    check(mts::s7m::s7m4_parse_ordinal_1_to_999("1000", 4) == 0, "parse rejects 1000 (>999)");
    for (int32_t ord = 1; ord <= 999; ++ord) {
        std::string s = std::to_string(ord);
        if (mts::s7m::s7m4_parse_ordinal_1_to_999(s.c_str(), s.size()) != ord) {
            check(false, "parse 1..999 round-trip");
            return;
        }
    }
    check(true, "parse accepts all canonical 1..999 bijectively");

    // Exhaustive bitset word-boundary check across all 999 positions
    {
        uint64_t bits[16] = {};
        check(mts::s7m::s7m4_find_lowest_unused_ordinal_bits(bits) == 1, "empty bitset -> ordinal 1");

        bool boundary_ok = true;
        for (int32_t hole = 1; hole <= 999; ++hole) {
            std::memset(bits, 0xFF, sizeof(bits));
            bits[static_cast<uint32_t>(hole) >> 6u] &= ~(1ULL << (static_cast<uint32_t>(hole) & 63u));
            if (mts::s7m::s7m4_find_lowest_unused_ordinal_bits(bits) != hole) {
                boundary_ok = false;
                break;
            }
        }
        check(boundary_ok, "s7m4_find_lowest_unused_ordinal_bits exact for every single hole in 1..999 (incl. 63/64/65/959/960/999)");

        std::memset(bits, 0xFF, sizeof(bits));
        // Clear bit 0 and bits 1000..1023 to verify internal masking still treats them as unusable!
        bits[0]  &= ~1ULL;
        bits[15] &= ((1ULL << 40u) - 1ULL);
        check(mts::s7m::s7m4_find_lowest_unused_ordinal_bits(bits) == 0,
              "saturated 1..999 bitset returns 0 (triggers >999 fallback) even if bit 0 / bits 1000..1023 are clear");
    }

    // 8,037-army late-game save scenario with mixed formats, gaps, non-seq names, and player-renamed literal armies
    {
        std::vector<std::unique_ptr<OwnedPnameNode>> pool;
        pool.reserve(8037);

        // Occupy ordinals 1..618 and 620..940 for HUM1_DEFENSE_ARMY (leaving hole at 619!)
        for (int32_t ord = 1; ord <= 940; ++ord) {
            if (ord == 619) continue;
            pool.push_back(OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", std::to_string(ord)));
        }
        // Occupy ordinal 619 for OTHER formats (must NOT block HUM1_DEFENSE_ARMY's 619!)
        for (int32_t ord = 1; ord <= 999; ++ord) {
            pool.push_back(OwnedPnameNode::make_seq("HUM1_ASSAULT_ARMY", std::to_string(ord)));
            pool.push_back(OwnedPnameNode::make_seq("HUM1_OCCUPATION_ARMY", std::to_string(ord)));
            pool.push_back(OwnedPnameNode::make_seq("ROBOTIC_DEFENSE_ARMY", std::to_string(ord)));
        }
        // Non-canonical numbers ("0619", "1000", "0") for HUM1_DEFENSE_ARMY (must NOT block 619!)
        pool.push_back(OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", "0619"));
        pool.push_back(OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", "1000"));
        pool.push_back(OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", "0"));
        // Player-renamed literal armies (is_literal = 1)
        pool.push_back(OwnedPnameNode::make_leaf("619th Planetary Guard", 1));
        pool.push_back(OwnedPnameNode::make_leaf("Emperor's Finest", 1));
        // Pad up to exactly 8,037 armies with xenomorph / clone / psionic armies
        while (pool.size() < 8037u) {
            const int32_t ord = static_cast<int32_t>((pool.size() % 900u) + 1u);
            pool.push_back(OwnedPnameNode::make_seq("XENOMORPH_ARMY", std::to_string(ord)));
        }

        std::vector<const mts::s7m::S7mPersistentName*> ptrs;
        ptrs.reserve(pool.size());
        for (const auto& up : pool) {
            ptrs.push_back(&up->node);
        }

        const char* kDefFmt = "HUM1_DEFENSE_ARMY";
        const int32_t got_def = mts::s7m::s7m4_scan_owned_armies_for_ordinal(
            ptrs.data(), ptrs.size(), kDefFmt, std::strlen(kDefFmt));
        check(got_def == 619, "8,037-army save scan finds exact hole 619 for HUM1_DEFENSE_ARMY");

        // HUM1_ASSAULT_ARMY has all 1..999 occupied -> must return 0 (fallback)
        const char* kAssFmt = "HUM1_ASSAULT_ARMY";
        const int32_t got_ass = mts::s7m::s7m4_scan_owned_armies_for_ordinal(
            ptrs.data(), ptrs.size(), kAssFmt, std::strlen(kAssFmt));
        check(got_ass == 0, "8,037-army save scan returns 0 when all 1..999 HUM1_ASSAULT_ARMY ordinals are taken");

        // Synthetic literal Murmur3 hash collision on hole 619 -> must safely return 0 (fallback)!
        auto lit_collide = OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", "619", 0, 1, 0);
        ptrs.push_back(&lit_collide->node);
        const int32_t got_collide = mts::s7m::s7m4_scan_owned_armies_for_ordinal(
            ptrs.data(), ptrs.size(), kDefFmt, std::strlen(kDefFmt));
        check(got_collide == 0, "S7M4a detects literal-child Murmur3 collision and safely triggers Vanilla fallback");
        ptrs.pop_back();

        // 16-thread concurrent read/scan stress test over the 8,037-army snapshot
        std::atomic<int> thread_failures{0};
        std::vector<std::thread> workers;
        for (int t = 0; t < 16; ++t) {
            workers.emplace_back([&, t]() {
                for (int r = 0; r < 40; ++r) {
                    const int32_t ord = mts::s7m::s7m4_scan_owned_armies_for_ordinal(
                        ptrs.data(), ptrs.size(), kDefFmt, std::strlen(kDefFmt));
                    if (ord != 619) {
                        thread_failures.fetch_add(1, std::memory_order_relaxed);
                        return;
                    }
                    std::vector<char> sbuf;
                    if (!mts::s7m::s7m4_serialize_persistent_name(
                            ptrs[static_cast<size_t>((t * 97 + r) % ptrs.size())], sbuf) ||
                        sbuf.empty()) {
                        thread_failures.fetch_add(1, std::memory_order_relaxed);
                        return;
                    }
                }
            });
        }
        for (auto& th : workers) {
            th.join();
        }
        check(thread_failures.load() == 0, "16-thread x 40-iter concurrent 8,037-army ordinal scan & serializer stress passed");
    }

    // 400 randomized fuzz empires comparing s7m4_scan_owned_armies_for_ordinal vs O(999*N) ref_vanilla_0x0050dea0_ordinal
    {
        std::mt19937 rng(0x574AF022u);
        const char* fmts[3] = { "FMT_ALPHA_GUARD", "FMT_BETA_CLONE_ARMY_LONG_KEY", "FMT_C" };
        bool fuzz_ok = true;
        for (int iter = 0; iter < 400; ++iter) {
            const size_t n_armies = rng() % 120u;
            std::vector<std::unique_ptr<OwnedPnameNode>> nodes;
            std::vector<const mts::s7m::S7mPersistentName*> ptrs;
            nodes.reserve(n_armies);
            ptrs.reserve(n_armies);

            for (size_t i = 0; i < n_armies; ++i) {
                const uint32_t mode = rng() % 6u;
                if (mode <= 3u) {
                    const char* f = fmts[rng() % 3u];
                    // Bias toward ordinals 1..35 so dense prefix packing & gaps happen frequently
                    const int32_t ord = (rng() % 5u != 0u)
                        ? static_cast<int32_t>((rng() % 35u) + 1u)
                        : static_cast<int32_t>((rng() % 1005u));
                    nodes.push_back(OwnedPnameNode::make_seq(f, std::to_string(ord)));
                } else if (mode == 4u) {
                    nodes.push_back(OwnedPnameNode::make_seq(fmts[0], "012"));
                } else {
                    nodes.push_back(OwnedPnameNode::make_leaf("CUSTOM_EVENT_ARMY"));
                }
                ptrs.push_back(&nodes.back()->node);
            }

            for (const char* qfmt : fmts) {
                const int32_t fast_ord = mts::s7m::s7m4_scan_owned_armies_for_ordinal(
                    ptrs.data(), ptrs.size(), qfmt, std::strlen(qfmt));
                const int32_t ref_ord  = ref_vanilla_0x0050dea0_ordinal(ptrs, qfmt);
                if (fast_ord != ref_ord) {
                    fuzz_ok = false;
                    break;
                }
            }
            if (!fuzz_ok) break;
        }
        check(fuzz_ok, "S7M4a bitset ordinal finder 100% identical to O(999*N) Vanilla reference across 1,200 fuzz queries");
    }
}

// ============================================================================
// Test 6: Module Env Gating & JSON Telemetry Formatting
// ============================================================================

void test_module_lifecycle_and_json() {
    SetEnvironmentVariableW(L"MTS_OPT_S7_MONTHLY", L"0");
    mts::MtContext ctx = {};
    mts::OptModuleResult r_off = mts::s7m::init_s7m_army(ctx);
    check(!r_off.enabled && !r_off.installed && r_off.hooks_ok == 0u,
          "init_s7m_army respects MTS_OPT_S7_MONTHLY=0");
    SetEnvironmentVariableW(L"MTS_OPT_S7_MONTHLY", nullptr);

    mts::OptModuleResult r_zero = mts::s7m::init_s7m_army(ctx);
    check(r_zero.enabled && !r_zero.installed && r_zero.hooks_ok == 0u,
          "init_s7m_army safely rejects exe_base == 0 without installing hooks");

    char json_buf[2048] = {};
    size_t pos = 0;
    mts::s7m::append_s7m_army_json(json_buf, sizeof(json_buf), &pos);
    check(pos > 40u &&
          std::strstr(json_buf, "\"s7m_army\":{") != nullptr &&
          std::strstr(json_buf, "\"s7m3_steady_skips\":") != nullptr &&
          std::strstr(json_buf, "\"s7m4a_bitset_hits\":") != nullptr &&
          std::strstr(json_buf, "\"s7m4b_fast_hits\":") != nullptr &&
          std::strstr(json_buf, "\"verify_mismatches\":0") != nullptr,
          "append_s7m_army_json emits complete valid JSON telemetry");

    mts::s7m::shutdown_s7m_army(false);
}

// ============================================================================
// Test 7: Hermetic End-to-End Live Detour Installation + Shadow-Verifier Test
// ============================================================================

namespace mock_live {

uint8_t* g_img           = nullptr;
uint32_t g_orig_m3_calls = 0;

uint8_t __fastcall vfn_ret_true(const void*) { return 1u; }
uint8_t __fastcall vfn_ret_false(const void*) { return 0u; }

uintptr_t g_vtbl_valid[16]   = { 0, reinterpret_cast<uintptr_t>(&vfn_ret_true) };
uintptr_t g_vtbl_invalid[16] = { 0, reinterpret_cast<uintptr_t>(&vfn_ret_false) };

struct MockScopeObj {
    uintptr_t* vptr;
    uint32_t   country_handle;
};

uint32_t* __fastcall vfn_get_country_handle(void* self, uint32_t* out_h) {
    *out_h = static_cast<MockScopeObj*>(self)->country_handle;
    return out_h;
}

uintptr_t g_vtbl_scope[16] = {};

void* __fastcall fn_resolve_scope(uint64_t val) {
    return reinterpret_cast<void*>(static_cast<uintptr_t>(val));
}

int32_t __fastcall fn_get_max_def_armies(void* col_raw) {
    return *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(col_raw) + 0x200u);
}

uint8_t __fastcall fn_can_species_spawn(void*, void*, void* sp_raw) {
    return *reinterpret_cast<const uint8_t*>(static_cast<const uint8_t*>(sp_raw) + 0x20u);
}

uint8_t __fastcall fn_pot_country(void*, void*) { return 1u; }

uint8_t __fastcall fn_pot_colony_sp(void* at_raw, void*, void* sp_raw) {
    const uint32_t req_sp = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(at_raw) + 0x20u);
    const uint32_t cur_sp = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(sp_raw) + 0x10u);
    return (req_sp == 0u || req_sp == cur_sp) ? 1u : 0u;
}

void* __fastcall fn_pdx_str_assign(void* dst_raw, const char* data, size_t len) {
    auto* dst = static_cast<mts::s7m::S7mPdxString*>(dst_raw);
    if (dst->cap >= 16u && dst->heap_ptr) {
        std::free(dst->heap_ptr);
    }
    dst->size = len;
    if (len < 16u) {
        std::memset(dst->sso_buf, 0, sizeof(dst->sso_buf));
        if (len > 0) std::memcpy(dst->sso_buf, data, len);
        dst->sso_buf[len] = '\0';
        dst->cap = 0x0fu;
    } else {
        const size_t cap = len | 0x0fu;
        char* p = static_cast<char*>(std::malloc(cap + 1u));
        std::memcpy(p, data, len);
        p[len] = '\0';
        dst->heap_ptr = p;
        dst->cap      = cap;
    }
    return dst;
}

void __fastcall fn_pdx_str_clear(void* s_raw) {
    auto* s = static_cast<mts::s7m::S7mPdxString*>(s_raw);
    if (s->cap >= 16u && s->heap_ptr) {
        std::free(s->heap_ptr);
    }
    std::memset(s->sso_buf, 0, sizeof(s->sso_buf));
    s->size = 0;
    s->cap  = 0x0fu;
}

void* __fastcall fn_seq_build_pname(const void* seq_fmt_raw, void* out_raw, int32_t ordinal) {
    const auto* seq_fmt = static_cast<const mts::s7m::S7mPdxString*>(seq_fmt_raw);
    auto*       out     = static_cast<mts::s7m::S7mPersistentName*>(out_raw);
    std::memset(out, 0, sizeof(*out));
    out->key.cap = 0x0fu;
    if (seq_fmt->size == 0) {
        return out;
    }
    fn_pdx_str_assign(&out->key, "%SEQ%", 5u);
    auto* params = static_cast<mts::s7m::S7mPersistentNameParam*>(
        std::calloc(2u, sizeof(mts::s7m::S7mPersistentNameParam)));
    params[0].param_key.cap = 0x0fu;
    params[1].param_key.cap = 0x0fu;
    fn_pdx_str_assign(&params[0].param_key, "fmt", 3u);
    fn_pdx_str_assign(&params[1].param_key, "num", 3u);

    auto* c0 = static_cast<mts::s7m::S7mPersistentName*>(std::calloc(1u, sizeof(mts::s7m::S7mPersistentName)));
    auto* c1 = static_cast<mts::s7m::S7mPersistentName*>(std::calloc(1u, sizeof(mts::s7m::S7mPersistentName)));
    c0->key.cap = 0x0fu;
    c1->key.cap = 0x0fu;
    fn_pdx_str_assign(&c0->key, seq_fmt->c_str(), std::strlen(seq_fmt->c_str()));
    std::string num_s = std::to_string(ordinal);
    fn_pdx_str_assign(&c1->key, num_s.c_str(), num_s.size());

    params[0].param_val = c0;
    params[1].param_val = c1;
    out->params_data    = params;
    out->params_cap     = 2;
    out->params_size    = 2;
    return out;
}

void __fastcall fn_pname_destruct(void* p_raw) {
    auto* p = static_cast<mts::s7m::S7mPersistentName*>(p_raw);
    if (p->params_data) {
        for (int32_t i = 0; i < p->params_size; ++i) {
            fn_pdx_str_clear(&p->params_data[i].param_key);
            if (p->params_data[i].param_val) {
                fn_pname_destruct(p->params_data[i].param_val);
                std::free(p->params_data[i].param_val);
            }
        }
        std::free(p->params_data);
        p->params_data = nullptr;
    }
    p->params_cap  = 0;
    p->params_size = 0;
    fn_pdx_str_clear(&p->key);
}

void* __fastcall fn_pname_move(void* dst_raw, void* src_raw) {
    std::memcpy(dst_raw, src_raw, sizeof(mts::s7m::S7mPersistentName));
    auto* src = static_cast<mts::s7m::S7mPersistentName*>(src_raw);
    std::memset(src, 0, sizeof(*src));
    src->key.cap = 0x0fu;
    return dst_raw;
}

uint8_t __fastcall fn_pname_eq(const void* a_raw, const void* b_raw) {
    return ref_vanilla_pname_equals_nonlit(
        static_cast<const mts::s7m::S7mPersistentName*>(a_raw),
        static_cast<const mts::s7m::S7mPersistentName*>(b_raw)) ? 1u : 0u;
}

uint32_t __fastcall fn_murmur3(uint32_t seed, const char* data, uint32_t len) {
    return mts::s7m::s7m4_pdx_murmur3_32(seed, data, len);
}

// Mock original Vanilla implementations jumped to by trampolines during VERIFY=1 / fallbacks
void __fastcall mock_orig_0x00a55c10(void* col_raw, uint8_t can_spawn, uint8_t) {
    ++g_orig_m3_calls;
    auto* col = static_cast<uint8_t*>(col_raw);
    // If mismatch flag (+0x204) set by test to simulate under-strength / excess, mutate hp/count
    const int32_t sim_mode = *reinterpret_cast<const int32_t*>(col + 0x204u);
    if (sim_mode == 1 && can_spawn) {
        // Simulate spawning 1 missing army
        ++(*reinterpret_cast<int32_t*>(col + 0xf4u));
    } else if (sim_mode == 2) {
        // Simulate marking 1 excess army TBK (hp = 0)
        const uint32_t* def_h = *reinterpret_cast<const uint32_t* const*>(col + 0xe8u);
        const uint8_t* pool   = *reinterpret_cast<const uint8_t* const*>(g_img + mts::s7m::army_rva::kGblArmyPool);
        const uintptr_t ents  = *reinterpret_cast<const uintptr_t*>(pool + 0x18u);
        auto* army0 = *reinterpret_cast<uint8_t**>(ents + (def_h[0] & 0xFFFFFFu) * 16u + 8u);
        *reinterpret_cast<int64_t*>(army0 + 0x140u) = 0;
    }
}

void* __fastcall mock_orig_0x003ebe80(const void* pname_raw, void* out_raw) {
    const auto* pname = static_cast<const mts::s7m::S7mPersistentName*>(pname_raw);
    auto*       out   = static_cast<mts::s7m::S7mPdxString*>(out_raw);
    std::memset(out, 0, sizeof(*out));
    out->cap = 0x0fu;
    std::string s = ref_vanilla_serialize_pname(pname);
    fn_pdx_str_assign(out, s.data(), s.size());
    return out;
}

void* __fastcall mock_orig_0x0050dea0(void*, void* out_raw, void* country_raw, const void*) {
    const auto* cbytes = static_cast<const uint8_t*>(country_raw);
    const auto* nl     = *reinterpret_cast<const uint8_t* const*>(cbytes + 0x1fa0u);
    const auto* seq_fmt = reinterpret_cast<const mts::s7m::S7mPdxString*>(nl + 0x198u + 0x48u);

    const int32_t cnt = *reinterpret_cast<const int32_t*>(cbytes + 0x2b74u);
    const uint32_t* handles = *reinterpret_cast<const uint32_t* const*>(cbytes + 0x2b68u);
    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(g_img + mts::s7m::army_rva::kGblArmyPool);
    const uintptr_t ents = *reinterpret_cast<const uintptr_t*>(pool + 0x18u);

    std::vector<const mts::s7m::S7mPersistentName*> pnames;
    for (int32_t i = 0; i < cnt; ++i) {
        const auto* army = *reinterpret_cast<const uint8_t* const*>(ents + (handles[i] & 0xFFFFFFu) * 16u + 8u);
        pnames.push_back(reinterpret_cast<const mts::s7m::S7mPersistentName*>(army + 0xe0u));
    }
    const int32_t ord = ref_vanilla_0x0050dea0_ordinal(pnames, seq_fmt->c_str());
    return fn_seq_build_pname(seq_fmt, out_raw, ord > 0 ? ord : 1);
}

void commit_rva_page(uint8_t* base, uint32_t rva, size_t span, DWORD prot) {
    const uintptr_t lo = (reinterpret_cast<uintptr_t>(base) + rva) & ~static_cast<uintptr_t>(0xFFFu);
    const uintptr_t hi = (reinterpret_cast<uintptr_t>(base) + rva + span + 0xFFFu) & ~static_cast<uintptr_t>(0xFFFu);
    VirtualAlloc(reinterpret_cast<void*>(lo), hi - lo, MEM_COMMIT, prot);
}

void write_abs_jmp(uint8_t* dst, void* target_fn) {
    dst[0] = 0xFF;
    dst[1] = 0x25;
    std::memset(dst + 2, 0, 4);
    const uint64_t addr = reinterpret_cast<uint64_t>(target_fn);
    std::memcpy(dst + 6, &addr, sizeof(addr));
}

} // namespace mock_live

void test_live_detours_and_shadow_verifier() {
    using namespace mts::s7m;
    constexpr size_t kImgSize = 0x03600000u; // 54 MiB virtual reservation
    auto* img = static_cast<uint8_t*>(VirtualAlloc(nullptr, kImgSize, MEM_RESERVE, PAGE_NOACCESS));
    check(img != nullptr, "VirtualAlloc MEM_RESERVE 54 MiB synthetic PE image");
    if (!img) return;
    mock_live::g_img = img;
    mock_live::g_vtbl_scope[11] = reinterpret_cast<uintptr_t>(&mock_live::vfn_get_country_handle);

    // Commit code pages for the 3 hooked RVAs and 13 helper RVAs
    const uint32_t code_rvas[] = {
        army_rva::kColonyUpdateDefenseArmies,
        army_rva::kNamelistGenSeqArmyName,
        army_rva::kPersistentNameGetString,
        army_rva::kFnGetMaxDefenseArmies,
        army_rva::kFnGetBestDefArmyForPop,
        army_rva::kFnResolveScopeOwnerObj,
        army_rva::kFnCanSpeciesSpawnDef,
        army_rva::kFnArmyTypePotCountry,
        army_rva::kFnArmyTypePotColonySp,
        army_rva::kFnSeqFormatBuildPname,
        army_rva::kFnPdxStringAssign,
        army_rva::kFnPdxStringClear,
        army_rva::kFnPnameMoveConstruct,
        army_rva::kFnPnameDestruct,
        army_rva::kFnPnameEquals,
        army_rva::kFnPdxMurmur3Seed32,
    };
    for (uint32_t r : code_rvas) {
        mock_live::commit_rva_page(img, r, 64u, PAGE_EXECUTE_READWRITE);
    }

    // Commit data pages for global pools & counters
    const uint32_t data_rvas[] = {
        army_rva::kGblPopGroupPool, army_rva::kGblNullPopGroup,
        army_rva::kGblSpeciesPool,  army_rva::kGblNullSpecies,
        army_rva::kGblCountryPool,  army_rva::kGblNullCountry,
        army_rva::kGblArmyPool,     army_rva::kGblNullArmy,
        army_rva::kGblRules,        army_rva::kGblArmyTypeDB,
        army_rva::kGblNullArmyType, army_rva::kGblGameState,
        army_rva::kGblPerfActive1,  army_rva::kGblGlobalRngCount,
    };
    for (uint32_t r : data_rvas) {
        mock_live::commit_rva_page(img, r, 16u, PAGE_READWRITE);
    }

    // Write exact 12B+ prologues + tail FF 25 jumps for the 3 hooked targets
    {
        // 0x00a55c10: 14B exact mov [rsp+..], r8b/dl/rcx + FF 25
        const uint8_t p1[14] = {
            0x44,0x88,0x44,0x24,0x18, 0x88,0x54,0x24,0x10, 0x48,0x89,0x4c,0x24,0x08
        };
        std::memcpy(img + army_rva::kColonyUpdateDefenseArmies, p1, 14u);
        mock_live::write_abs_jmp(img + army_rva::kColonyUpdateDefenseArmies + 14u,
                                 reinterpret_cast<void*>(&mock_live::mock_orig_0x00a55c10));

        // 0x0050dea0: 15B exact mov rax, rsp; mov [rax+..], r9/r8/rdx + FF 25
        const uint8_t p2[15] = {
            0x48,0x8b,0xc4, 0x4c,0x89,0x48,0x20, 0x4c,0x89,0x40,0x18, 0x48,0x89,0x50,0x10
        };
        std::memcpy(img + army_rva::kNamelistGenSeqArmyName, p2, 15u);
        mock_live::write_abs_jmp(img + army_rva::kNamelistGenSeqArmyName + 15u,
                                 reinterpret_cast<void*>(&mock_live::mock_orig_0x0050dea0));

        // 0x003ebe80: 12B exact sig (ends with push rbp; push rsi) + 2B pop rsi; pop rbp + FF 25
        const uint8_t p3[14] = {
            0x48,0x89,0x5c,0x24,0x20, 0x48,0x89,0x54,0x24,0x10, 0x55,0x56, 0x5e,0x5d
        };
        std::memcpy(img + army_rva::kPersistentNameGetString, p3, 14u);
        mock_live::write_abs_jmp(img + army_rva::kPersistentNameGetString + 14u,
                                 reinterpret_cast<void*>(&mock_live::mock_orig_0x003ebe80));
    }

    // Write helper stubs
    mock_live::write_abs_jmp(img + army_rva::kFnGetMaxDefenseArmies,  reinterpret_cast<void*>(&mock_live::fn_get_max_def_armies));
    mock_live::write_abs_jmp(img + army_rva::kFnResolveScopeOwnerObj, reinterpret_cast<void*>(&mock_live::fn_resolve_scope));
    mock_live::write_abs_jmp(img + army_rva::kFnCanSpeciesSpawnDef,   reinterpret_cast<void*>(&mock_live::fn_can_species_spawn));
    mock_live::write_abs_jmp(img + army_rva::kFnArmyTypePotCountry,   reinterpret_cast<void*>(&mock_live::fn_pot_country));
    mock_live::write_abs_jmp(img + army_rva::kFnArmyTypePotColonySp,  reinterpret_cast<void*>(&mock_live::fn_pot_colony_sp));
    mock_live::write_abs_jmp(img + army_rva::kFnSeqFormatBuildPname,  reinterpret_cast<void*>(&mock_live::fn_seq_build_pname));
    mock_live::write_abs_jmp(img + army_rva::kFnPdxStringAssign,      reinterpret_cast<void*>(&mock_live::fn_pdx_str_assign));
    mock_live::write_abs_jmp(img + army_rva::kFnPdxStringClear,       reinterpret_cast<void*>(&mock_live::fn_pdx_str_clear));
    mock_live::write_abs_jmp(img + army_rva::kFnPnameMoveConstruct,   reinterpret_cast<void*>(&mock_live::fn_pname_move));
    mock_live::write_abs_jmp(img + army_rva::kFnPnameDestruct,        reinterpret_cast<void*>(&mock_live::fn_pname_destruct));
    mock_live::write_abs_jmp(img + army_rva::kFnPnameEquals,          reinterpret_cast<void*>(&mock_live::fn_pname_eq));
    mock_live::write_abs_jmp(img + army_rva::kFnPdxMurmur3Seed32,     reinterpret_cast<void*>(&mock_live::fn_murmur3));
    FlushInstructionCache(GetCurrentProcess(), img, kImgSize);

    // Build mock pools & entities
    struct PoolSlot { uint64_t link; void* ptr; };
    auto make_pool = [](std::vector<PoolSlot>& slots, std::vector<uint8_t>& pool_hdr) {
        pool_hdr.assign(0x40u, 0);
        void* p_slots = slots.data();
        const uint32_t cap = static_cast<uint32_t>(slots.size());
        std::memcpy(pool_hdr.data() + 0x18u, &p_slots, sizeof(p_slots));
        std::memcpy(pool_hdr.data() + 0x20u, &cap, sizeof(cap));
    };

    // Null sentinels
    std::vector<uint8_t> null_at(0x980u, 0), at_human(0x980u, 0), at_robot(0x980u, 0);
    *reinterpret_cast<uintptr_t**>(null_at.data())  = mock_live::g_vtbl_invalid;
    *reinterpret_cast<uintptr_t**>(at_human.data()) = mock_live::g_vtbl_valid;
    *reinterpret_cast<uintptr_t**>(at_robot.data()) = mock_live::g_vtbl_valid;
    at_human[0x338u] = 1u;
    at_robot[0x338u] = 1u;
    *reinterpret_cast<uint32_t*>(at_human.data() + 0x20u)  = 0x01000001u;
    *reinterpret_cast<uint32_t*>(at_robot.data() + 0x20u)  = 0x01000002u;
    *reinterpret_cast<int32_t*>(at_human.data() + 0x5d4u)  = 1;
    *reinterpret_cast<int32_t*>(at_robot.data() + 0x5d4u)  = 1;
    *reinterpret_cast<int64_t*>(at_human.data() + 0x348u)  = 125000LL;
    *reinterpret_cast<int64_t*>(at_human.data() + 0x948u)  = 100000LL;
    *reinterpret_cast<int64_t*>(at_robot.data() + 0x348u)  = 125000LL;
    *reinterpret_cast<int64_t*>(at_robot.data() + 0x948u)  = 100000LL;

    void* db_entries[2] = { at_human.data(), at_robot.data() };
    std::vector<uint8_t> army_db(0x80u, 0);
    *reinterpret_cast<void***>(army_db.data() + 0x58u) = db_entries;
    *reinterpret_cast<int32_t*>(army_db.data() + 0x64u) = 2;

    // Species 1 (Human, id=101, handle=0x01000001) & Species 2 (Robot, id=102, handle=0x01000002)
    std::vector<uint8_t> sp_null(0x40u, 0), sp1(0x40u, 0), sp2(0x40u, 0);
    *reinterpret_cast<uint32_t*>(sp_null.data() + 0x10u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(sp1.data() + 0x10u)     = 0x01000001u;
    *reinterpret_cast<uint32_t*>(sp2.data() + 0x10u)     = 0x01000002u;
    sp1[0x20u] = 1u;
    sp2[0x20u] = 1u;
    std::vector<PoolSlot> sp_slots(4, {0, nullptr});
    sp_slots[1].ptr = sp1.data();
    sp_slots[2].ptr = sp2.data();
    std::vector<uint8_t> sp_pool;
    make_pool(sp_slots, sp_pool);

    // 10 PopGroups (7 Human x 100 = 700, 3 Robot x 100 = 300)
    std::vector<std::vector<uint8_t>> pgs(10, std::vector<uint8_t>(0x400u, 0));
    std::vector<PoolSlot> pg_slots(16, {0, nullptr});
    std::vector<uint32_t> pg_handles(10);
    for (size_t i = 0; i < 10; ++i) {
        const uint32_t h = 0x02000000u | static_cast<uint32_t>(i + 1u);
        pg_handles[i] = h;
        *reinterpret_cast<uint32_t*>(pgs[i].data() + 0x10u)  = h;
        *reinterpret_cast<uint32_t*>(pgs[i].data() + 0x198u) = (i < 7u) ? 0x01000001u : 0x01000002u;
        *reinterpret_cast<int32_t*>(pgs[i].data() + 0x3d0u)  = 100;
        pg_slots[i + 1u].ptr = pgs[i].data();
    }
    std::vector<uint8_t> pg_null(0x400u, 0), pg_pool;
    make_pool(pg_slots, pg_pool);

    // 4 Armies (ordinals 1, 2, 4 -> hole at 3! 3 Human + 1 Robot)
    std::vector<std::unique_ptr<OwnedPnameNode>> army_pnames;
    army_pnames.push_back(OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", "1"));
    army_pnames.push_back(OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", "2"));
    army_pnames.push_back(OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", "4"));
    army_pnames.push_back(OwnedPnameNode::make_seq("HUM1_DEFENSE_ARMY", "5"));

    std::vector<std::vector<uint8_t>> armies(4, std::vector<uint8_t>(0x200u, 0));
    std::vector<PoolSlot> army_slots(8, {0, nullptr});
    std::vector<uint32_t> army_handles(4);
    for (size_t i = 0; i < 4; ++i) {
        const uint32_t h = 0x03000000u | static_cast<uint32_t>(i + 1u);
        army_handles[i] = h;
        *reinterpret_cast<uint32_t*>(armies[i].data() + 0x10u) = h;
        std::memcpy(armies[i].data() + 0xe0u, &army_pnames[i]->node, sizeof(S7mPersistentName));
        *reinterpret_cast<void**>(armies[i].data() + 0x138u)    = (i < 3u) ? at_human.data() : at_robot.data();
        *reinterpret_cast<int64_t*>(armies[i].data() + 0x140u)  = 125000LL;
        *reinterpret_cast<uint32_t*>(armies[i].data() + 0x168u) = (i < 3u) ? 0x01000001u : 0x01000002u;
        army_slots[i + 1u].ptr = armies[i].data();
    }
    std::vector<uint8_t> army_null(0x200u, 0), army_pool;
    make_pool(army_slots, army_pool);

    // Namelist + Country
    std::vector<uint8_t> namelist(0x220u, 0);
    *reinterpret_cast<uintptr_t**>(namelist.data()) = mock_live::g_vtbl_valid;
    auto* nl_default_seq = reinterpret_cast<S7mPdxString*>(namelist.data() + 0x198u + 0x48u);
    nl_default_seq->cap  = 0x0fu;
    mock_live::fn_pdx_str_assign(nl_default_seq, "HUM1_DEFENSE_ARMY", 17u);

    std::vector<uint8_t> country(0x2c00u, 0), country_null(0x100u, 0);
    *reinterpret_cast<uintptr_t**>(country.data() + 0x18u)      = mock_live::g_vtbl_valid;
    *reinterpret_cast<uintptr_t**>(country_null.data() + 0x18u) = mock_live::g_vtbl_invalid;
    *reinterpret_cast<uint32_t*>(country.data() + 0x20u)        = 0x04000001u;
    *reinterpret_cast<void**>(country.data() + 0x1fa0u)         = namelist.data();
    *reinterpret_cast<uint32_t**>(country.data() + 0x2b68u)     = army_handles.data();
    *reinterpret_cast<int32_t*>(country.data() + 0x2b74u)       = 4;
    std::vector<PoolSlot> country_slots(4, {0, nullptr});
    country_slots[1].ptr = country.data();
    std::vector<uint8_t> country_pool;
    make_pool(country_slots, country_pool);

    // Colony + GameState
    mock_live::MockScopeObj scope_obj{ mock_live::g_vtbl_scope, 0x04000001u };
    std::vector<uint8_t> colony(0x1200u, 0), gamestate(0x2000u, 0);
    *reinterpret_cast<uint32_t**>(colony.data() + 0x20u)  = pg_handles.data();
    *reinterpret_cast<int32_t*>(colony.data() + 0x2cu)    = 10;
    *reinterpret_cast<uint32_t**>(colony.data() + 0xe8u)  = army_handles.data();
    *reinterpret_cast<int32_t*>(colony.data() + 0xf4u)    = 4;
    *reinterpret_cast<uint64_t*>(colony.data() + 0x10f8u) = reinterpret_cast<uintptr_t>(&scope_obj);
    *reinterpret_cast<int32_t*>(colony.data() + 0x200u)   = 4; // desired quota = 4

    // Bind global pointers inside synthetic PE image
    *reinterpret_cast<void**>(img + army_rva::kGblPopGroupPool) = pg_pool.data();
    *reinterpret_cast<void**>(img + army_rva::kGblNullPopGroup) = pg_null.data();
    *reinterpret_cast<void**>(img + army_rva::kGblSpeciesPool)  = sp_pool.data();
    *reinterpret_cast<void**>(img + army_rva::kGblNullSpecies)  = sp_null.data();
    *reinterpret_cast<void**>(img + army_rva::kGblCountryPool)  = country_pool.data();
    *reinterpret_cast<void**>(img + army_rva::kGblNullCountry)  = country_null.data();
    *reinterpret_cast<void**>(img + army_rva::kGblArmyPool)     = army_pool.data();
    *reinterpret_cast<void**>(img + army_rva::kGblNullArmy)     = army_null.data();
    *reinterpret_cast<void**>(img + army_rva::kGblArmyTypeDB)   = army_db.data();
    *reinterpret_cast<void**>(img + army_rva::kGblNullArmyType) = null_at.data();
    *reinterpret_cast<void**>(img + army_rva::kGblGameState)    = gamestate.data();

    // Initialize module with MTS_S7_MONTHLY_VERIFY=1!
    SetEnvironmentVariableW(L"MTS_S7_MONTHLY_VERIFY", L"1");
    mts::MtContext ctx = {};
    ctx.exe_base = reinterpret_cast<uintptr_t>(img);
    mts::OptModuleResult init_res = init_s7m_army(ctx);
    check(init_res.enabled && init_res.installed && init_res.hooks_ok == 3u && init_res.hooks_failed == 0u,
          "init_s7m_army installs all 3 detours with MTS_S7_MONTHLY_VERIFY=1");

    using FnM3  = void  (__fastcall*)(void*, uint8_t, uint8_t);
    using FnM4a = void* (__fastcall*)(void*, void*, void*, const void*);
    using FnM4b = void* (__fastcall*)(const void*, void*);
    const auto call_m3  = reinterpret_cast<FnM3>(img + army_rva::kColonyUpdateDefenseArmies);
    const auto call_m4a = reinterpret_cast<FnM4a>(img + army_rva::kNamelistGenSeqArmyName);
    const auto call_m4b = reinterpret_cast<FnM4b>(img + army_rva::kPersistentNameGetString);

    // 1) S7M3 steady-state peaceful colony (10 pop_groups -> 2 unique species, 4 matching armies)
    call_m3(colony.data(), 1u, 0u);

    // 2) S7M3 zero-quota empty colony fast-skip
    *reinterpret_cast<int32_t*>(colony.data() + 0x200u) = 0;
    *reinterpret_cast<int32_t*>(colony.data() + 0xf4u)  = 0;
    call_m3(colony.data(), 1u, 0u);

    // 3) S7M3 under-strength mutating colony -> delegates to orig_0x00a55c10!
    *reinterpret_cast<int32_t*>(colony.data() + 0x200u) = 4;
    *reinterpret_cast<int32_t*>(colony.data() + 0xf4u)  = 3;
    *reinterpret_cast<int32_t*>(colony.data() + 0x204u) = 1; // spawn 1
    call_m3(colony.data(), 1u, 0u);
    check(*reinterpret_cast<int32_t*>(colony.data() + 0xf4u) == 4,
          "S7M3 under-strength colony delegated cleanly to orig_0x00a55c10 spawn");

    // 4) S7M4b live detour + shadow verifier on %SEQ% CPersistentName
    S7mPdxString out_serialized = {};
    call_m4b(&army_pnames[2]->node, &out_serialized);
    check(std::strcmp(out_serialized.c_str(), "%SEQ%\x07" "fmt\x07(HUM1_DEFENSE_ARMY\x07)\x07" "num\x07(4\x07)") == 0,
          "S7M4b live detour serialized %SEQ% name identically under VERIFY=1");
    mock_live::fn_pdx_str_clear(&out_serialized);

    // 5) S7M4a live detour + shadow verifier on 4-army country (ordinals 1,2,4,5 -> picks hole 3!)
    S7mPersistentName gen_pname = {};
    call_m4a(gamestate.data(), &gen_pname, country.data(), nullptr);
    check(gen_pname.params_size == 2 &&
          gen_pname.params_data != nullptr &&
          gen_pname.params_data[1].param_val != nullptr &&
          std::strcmp(gen_pname.params_data[1].param_val->key.c_str(), "3") == 0,
          "S7M4a live detour selected exact hole ordinal '3' under VERIFY=1");
    mock_live::fn_pname_destruct(&gen_pname);

    // Inspect telemetry JSON to assert verify_checks >= 4 and verify_mismatches == 0!
    char json_buf[2048] = {};
    size_t jpos = 0;
    append_s7m_army_json(json_buf, sizeof(json_buf), &jpos);
    const bool json_ok =
        std::strstr(json_buf, "\"s7m3_zero_quota_skips\":1") != nullptr &&
        std::strstr(json_buf, "\"s7m3_steady_skips\":1") != nullptr &&
        std::strstr(json_buf, "\"s7m3_fallbacks\":1") != nullptr &&
        std::strstr(json_buf, "\"s7m3_pop_groups_seen\":20") != nullptr &&
        std::strstr(json_buf, "\"s7m3_unique_species_eval\":4") != nullptr &&
        std::strstr(json_buf, "\"s7m4a_bitset_hits\":1") != nullptr &&
        std::strstr(json_buf, "\"s7m4b_fast_hits\":1") != nullptr &&
        std::strstr(json_buf, "\"verify_checks\":4") != nullptr &&
        std::strstr(json_buf, "\"verify_mismatches\":0") != nullptr;
    if (!json_ok) {
        std::printf("  [DIAG json] %s\n", json_buf);
    }
    check(json_ok, "Live shadow-verifier ran all 4 S7M3/S7M4a/S7M4b checks with 0 mismatches");

    mts::mts_uninstall_all_detours();
    shutdown_s7m_army(false);
    SetEnvironmentVariableW(L"MTS_S7_MONTHLY_VERIFY", nullptr);
    mock_live::fn_pdx_str_clear(nl_default_seq);
    VirtualFree(img, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::printf("=== test_s7m_army (Stage 7A Slice 2: S7M3 Defense-Army Quota + S7M4 Ordinal Bitset) ===\n");
    test_verify_table_and_live_pe64();
    test_fixed_mul_exact();
    test_s7m3_quota_and_steady_state();
    test_s7m4b_serializer();
    test_s7m4a_ordinal_bitset();
    test_module_lifecycle_and_json();
    test_live_detours_and_shadow_verifier();

    std::printf("Summary: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
