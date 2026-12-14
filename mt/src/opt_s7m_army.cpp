#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s7m_army.h"

#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

namespace mts::s7m {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2 9281, TS=0x6b12a621)
// ============================================================================

constexpr uint8_t kSigColonyUpdateDefenseArmies[12] = {
    0x44, 0x88, 0x44, 0x24, 0x18, 0x88, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4c
};
constexpr uint8_t kSigNamelistGenSeqArmyName[12] = {
    0x48, 0x8b, 0xc4, 0x4c, 0x89, 0x48, 0x20, 0x4c, 0x89, 0x40, 0x18, 0x48
};
constexpr uint8_t kSigPersistentNameGetString[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x20, 0x48, 0x89, 0x54, 0x24, 0x10, 0x55, 0x56
};

constexpr S7mArmyVerifyEntry kS7mArmyVerifyTable[] = {
    {
        "S7M3_ColonyUpdateDefenseArmies",
        army_rva::kColonyUpdateDefenseArmies,
        kSigColonyUpdateDefenseArmies,
        sizeof(kSigColonyUpdateDefenseArmies),
        false
    },
    {
        "S7M4a_NamelistGenSeqArmyName",
        army_rva::kNamelistGenSeqArmyName,
        kSigNamelistGenSeqArmyName,
        sizeof(kSigNamelistGenSeqArmyName),
        false
    },
    {
        "S7M4b_PersistentNameGetString",
        army_rva::kPersistentNameGetString,
        kSigPersistentNameGetString,
        sizeof(kSigPersistentNameGetString),
        false
    },
};

// ============================================================================
// Engine Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================

using ColonyUpdateDefenseArmiesFn = void     (__fastcall*)(void* colony, uint8_t can_spawn, uint8_t arg2);
using NamelistGenSeqArmyNameFn    = void*    (__fastcall*)(void* self_unused, void* out_pname, void* country, const void* tag);
using PersistentNameGetStringFn   = void*    (__fastcall*)(const void* pname, void* out_pdx_str);

using GetMaxDefenseArmiesFn       = int32_t  (__fastcall*)(void* colony);
using GetBestDefArmyForPopFn      = void*    (__fastcall*)(void* colony, void* pop_group);
using ResolveScopeOwnerObjFn      = void*    (__fastcall*)(uint64_t scope_val);
using CanSpeciesSpawnDefFn        = uint8_t  (__fastcall*)(void* rules, void* country, void* species);
using ArmyTypePotCountryFn        = uint8_t  (__fastcall*)(void* army_type, void* country);
using ArmyTypePotColonySpFn       = uint8_t  (__fastcall*)(void* army_type, void* colony, void* species);
using SeqFormatBuildPnameFn       = void*    (__fastcall*)(const void* seq_fmt_pdx_str, void* out_pname, int32_t ordinal);
using PdxStringAssignFn           = void*    (__fastcall*)(void* dst_pdx_str, const char* data, size_t len);
using PdxStringClearFn            = void     (__fastcall*)(void* pdx_str);
using PnameMoveConstructFn        = void*    (__fastcall*)(void* dst_pname, void* src_pname);
using PnameDestructFn             = void     (__fastcall*)(void* pname);
using PnameEqualsFn               = uint8_t  (__fastcall*)(const void* lhs_pname, const void* rhs_pname);
using PdxMurmur3Seed32Fn          = uint32_t (__fastcall*)(uint32_t seed, const char* data, uint32_t len);

using VfnIsValidFn                = uint8_t  (__fastcall*)(const void* obj);
using VfnGetCountryHandleFn       = uint32_t*(__fastcall*)(void* scope_obj, uint32_t* out_handle);

// ============================================================================
// Module Runtime State & Telemetry Counters
// ============================================================================

uintptr_t g_exe_base         = 0;
MtLogFn   g_log_fn           = nullptr;
bool      g_enabled          = false;
bool      g_installed        = false;
bool      g_opt_quota        = false;
bool      g_opt_ordinal      = false;
bool      g_verify           = false;

ColonyUpdateDefenseArmiesFn g_orig_colony_update_def_armies = nullptr;
NamelistGenSeqArmyNameFn    g_orig_namelist_gen_seq_name    = nullptr;
PersistentNameGetStringFn   g_orig_pname_get_string         = nullptr;

GetMaxDefenseArmiesFn       g_fn_get_max_def_armies         = nullptr;
GetBestDefArmyForPopFn      g_fn_get_best_def_army_for_pop  = nullptr;
ResolveScopeOwnerObjFn      g_fn_resolve_scope_owner_obj    = nullptr;
CanSpeciesSpawnDefFn        g_fn_can_species_spawn_def      = nullptr;
ArmyTypePotCountryFn        g_fn_army_type_pot_country      = nullptr;
ArmyTypePotColonySpFn       g_fn_army_type_pot_colony_sp    = nullptr;
SeqFormatBuildPnameFn       g_fn_seq_fmt_build_pname        = nullptr;
PdxStringAssignFn           g_fn_pdx_string_assign          = nullptr;
PdxStringClearFn            g_fn_pdx_string_clear           = nullptr;
PnameMoveConstructFn        g_fn_pname_move_construct       = nullptr;
PnameDestructFn             g_fn_pname_destruct             = nullptr;
PnameEqualsFn               g_fn_pname_equals               = nullptr;
PdxMurmur3Seed32Fn          g_fn_pdx_murmur3_32             = nullptr;

std::atomic<uint64_t> g_s7m3_calls{0};
std::atomic<uint64_t> g_s7m3_zero_quota_skips{0};
std::atomic<uint64_t> g_s7m3_steady_skips{0};
std::atomic<uint64_t> g_s7m3_fallbacks{0};
std::atomic<uint64_t> g_s7m3_pop_groups_seen{0};
std::atomic<uint64_t> g_s7m3_unique_species_eval{0};

std::atomic<uint64_t> g_s7m4a_calls{0};
std::atomic<uint64_t> g_s7m4a_bitset_hits{0};
std::atomic<uint64_t> g_s7m4a_fallbacks{0};
std::atomic<uint64_t> g_s7m4a_armies_scanned{0};

std::atomic<uint64_t> g_s7m4b_calls{0};
std::atomic<uint64_t> g_s7m4b_fast_hits{0};
std::atomic<uint64_t> g_s7m4b_fallbacks{0};

std::atomic<uint64_t> g_verify_checks{0};
std::atomic<uint64_t> g_verify_mismatches{0};

thread_local bool tls_in_pname_verify = false;

void s7m_logf(const char* fmt, ...) {
    if (!g_log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_log_fn("%s", buf);
}

// ============================================================================
// Low-Level Engine Pool & Vtable Helpers
// ============================================================================

inline bool call_vfn_is_valid(const void* obj) noexcept {
    if (!obj) return false;
    const uintptr_t vptr = *reinterpret_cast<const uintptr_t*>(obj);
    if (!vptr) return false;
    const auto fn = *reinterpret_cast<const VfnIsValidFn*>(vptr + 0x08u);
    return fn ? (fn(obj) != 0) : false;
}

// Resolves a 24-bit slot + 8-bit generation entity handle in a Clausewitz CEntityPool.
// Note: `handle_off` is +0x10 for CPopGroup/CSpecies/CArmy and +0x20 for CCountry.
inline void* resolve_entity_pool_handle(
    uintptr_t pool_gbl_rva,
    uintptr_t null_gbl_rva,
    uint32_t  handle,
    size_t    handle_off) noexcept
{
    void* const null_ent = *reinterpret_cast<void* const*>(g_exe_base + null_gbl_rva);
    const uint8_t* const pool = *reinterpret_cast<const uint8_t* const*>(g_exe_base + pool_gbl_rva);
    if (!pool) return null_ent;

    const uint32_t slot = handle & 0x00FFFFFFu;
    const uint32_t cap  = *reinterpret_cast<const uint32_t*>(pool + 0x20u);
    if (slot >= cap) return null_ent;

    const uintptr_t entries_base = *reinterpret_cast<const uintptr_t*>(pool + 0x18u);
    if (!entries_base) return null_ent;

    void* const ent = *reinterpret_cast<void* const*>(
        entries_base + static_cast<size_t>(slot) * 16u + 8u);
    if (!ent) return null_ent;

    const uint32_t ent_handle = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(ent) + handle_off);
    return (ent_handle == handle) ? ent : null_ent;
}

inline void* resolve_colony_owner_country(const uint8_t* colony) noexcept {
    const uint64_t scope_val = *reinterpret_cast<const uint64_t*>(colony + 0x10f8u);
    void* const scope_obj = g_fn_resolve_scope_owner_obj(scope_val);
    if (!scope_obj) {
        return *reinterpret_cast<void* const*>(g_exe_base + army_rva::kGblNullCountry);
    }
    const uintptr_t vptr = *reinterpret_cast<const uintptr_t*>(scope_obj);
    const auto get_h = *reinterpret_cast<const VfnGetCountryHandleFn*>(vptr + 0x58u);
    uint32_t tmp_handle = 0xFFFFFFFFu;
    const uint32_t* p_handle = get_h(scope_obj, &tmp_handle);
    const uint32_t country_h = p_handle ? *p_handle : tmp_handle;
    return resolve_entity_pool_handle(
        army_rva::kGblCountryPool, army_rva::kGblNullCountry, country_h, 0x20u);
}

// ============================================================================
// Pre-Filtered Pop-Spawned Defense CArmyType Snapshot (Thread-Local / Lazy)
// ============================================================================

struct PopSpawnedArmyTypeCache {
    const void*        db_data_ptr            = nullptr;
    int32_t            db_count               = -1;
    bool               has_pop_scope_modifier = false;
    std::vector<void*> pop_spawned_types;
};

thread_local PopSpawnedArmyTypeCache tls_army_db_cache;

const PopSpawnedArmyTypeCache* get_pop_spawned_army_types() noexcept {
    const uint8_t* const db = *reinterpret_cast<const uint8_t* const*>(
        g_exe_base + army_rva::kGblArmyTypeDB);
    if (!db) return nullptr;

    void* const* const data  = *reinterpret_cast<void* const* const*>(db + 0x58u);
    const int32_t      count = *reinterpret_cast<const int32_t*>(db + 0x64u);
    if (count < 0 || (count > 0 && !data)) return nullptr;

    PopSpawnedArmyTypeCache& c = tls_army_db_cache;
    if (c.db_data_ptr == data && c.db_count == count) {
        return &c;
    }

    c.db_data_ptr            = data;
    c.db_count               = count;
    c.has_pop_scope_modifier = false;
    c.pop_spawned_types.clear();

    for (int32_t i = 0; i < count; ++i) {
        void* const at = data[i];
        if (!at) continue;
        const auto* at_bytes = static_cast<const uint8_t*>(at);
        if (at_bytes[0x338u] == 0) continue; // is_pop_spawned == false
        c.pop_spawned_types.push_back(at);
        const int32_t mod_count = *reinterpret_cast<const int32_t*>(at_bytes + 0x964u);
        if (mod_count > 0) {
            c.has_pop_scope_modifier = true;
        }
    }
    return &c;
}

// Direct zero-alloc equivalent of 0x00ef7f70 when all pop-spawned army types have
// spawn_chance.modifiers.size == 0 (+0x964 == 0) and script profiler (+0x0339b42b) is off.
void* eval_best_defense_army_type_fast(
    void*                          colony,
    void*                          owner_country,
    void*                          species,
    const PopSpawnedArmyTypeCache& db_cache) noexcept
{
    void*   best_type   = *reinterpret_cast<void* const*>(g_exe_base + army_rva::kGblNullArmyType);
    int64_t best_weight = -100000LL; // 0xfffffffffffe7960 (-1.0 in CFixedPoint)
    bool    best_valid  = false;

    for (void* const at : db_cache.pop_spawned_types) {
        const auto* at_bytes = static_cast<const uint8_t*>(at);

        // 0x00469fc0(at, owner_country): returns true immediately when [at + 0x6ac] == 0
        const int32_t pot_country_cnt = *reinterpret_cast<const int32_t*>(at_bytes + 0x6acu);
        if (pot_country_cnt != 0) {
            if (!g_fn_army_type_pot_country(at, owner_country)) {
                continue;
            }
        }

        // 0x0046a190(at, colony, species): returns true immediately when [at + 0x5d4] == 0
        const int32_t pot_colony_cnt = *reinterpret_cast<const int32_t*>(at_bytes + 0x5d4u);
        if (pot_colony_cnt != 0) {
            if (!g_fn_army_type_pot_colony_sp(at, colony, species)) {
                continue;
            }
        }

        const int64_t health = *reinterpret_cast<const int64_t*>(at_bytes + 0x348u);
        const int64_t chance = *reinterpret_cast<const int64_t*>(at_bytes + 0x948u);
        const int64_t weight = s7m_fixed_mul_exact(health, chance);

        if (weight > best_weight) {
            best_weight = weight;
            best_type   = at;
            best_valid  = false;
        } else if (!best_valid) {
            if (call_vfn_is_valid(best_type)) {
                best_valid = true;
            } else {
                best_weight = weight;
                best_type   = at;
                best_valid  = false;
            }
        }
    }
    return best_type;
}

// ============================================================================
// Fast Stack/TLS Single-Pass CPersistentName Serializer Helper (S7M4b)
// ============================================================================

struct FastCharSink {
    char*               stack_buf;
    size_t              stack_cap;
    size_t              len = 0;
    std::vector<char>*  heap_fallback = nullptr;
    bool                using_heap = false;

    void append(const char* src, size_t n) {
        if (n == 0) return;
        if (!using_heap) {
            if (len + n <= stack_cap) {
                std::memcpy(stack_buf + len, src, n);
                len += n;
                return;
            }
            heap_fallback->assign(stack_buf, stack_buf + len);
            heap_fallback->reserve(std::max((len + n) * 2u, static_cast<size_t>(1024u)));
            using_heap = true;
        }
        heap_fallback->insert(heap_fallback->end(), src, src + n);
        len = heap_fallback->size();
    }

    void push_back(char c) {
        append(&c, 1u);
    }

    const char* data() const noexcept {
        return using_heap ? heap_fallback->data() : stack_buf;
    }
};

bool serialize_pname_into_sink(
    const S7mPersistentName* pname,
    FastCharSink&            sink,
    int                      depth,
    int                      max_depth)
{
    if (!pname || depth > max_depth) {
        return false;
    }
    const char* const key_cstr = pname->key.c_str();
    if (!key_cstr) return false;
    sink.append(key_cstr, std::strlen(key_cstr));

    const int32_t nparams = pname->params_size;
    if (nparams < 0) return false;
    if (nparams > 0) {
        const S7mPersistentNameParam* const params = pname->params_data;
        if (!params) return false;
        for (int32_t i = 0; i < nparams; ++i) {
            sink.push_back('\x07');
            const char* const pkey_cstr = params[i].param_key.c_str();
            if (!pkey_cstr) return false;
            sink.append(pkey_cstr, std::strlen(pkey_cstr));
            sink.append("\x07(", 2u);
            if (params[i].param_val != nullptr) {
                if (!serialize_pname_into_sink(params[i].param_val, sink, depth + 1, max_depth)) {
                    return false;
                }
            }
            sink.append("\x07)", 2u);
        }
    }
    return true;
}

inline void init_empty_pdx_string(S7mPdxString* s) noexcept {
    s->alloc_tag    = 0;
    s->pad0         = 0;
    s->custom_alloc = nullptr;
    std::memset(s->sso_buf, 0, sizeof(s->sso_buf));
    s->size         = 0;
    s->cap          = 0x0fu;
}

// Compute exact Murmur3 hash of `%SEQ%\x07fmt\x07(<fmt>\x07)\x07num\x07(<ord>\x07)`
// without constructing any CPersistentName or heap CPdxString.
uint32_t hash_seq_candidate_serialized(
    const char*        fmt_cstr,
    size_t             fmt_len,
    int32_t            ordinal,
    PdxMurmur3Seed32Fn fn_hash)
{
    char ord_digits[16];
    int  ord_len = 0;
    int32_t v = ordinal;
    char rev[16];
    while (v > 0) {
        rev[ord_len++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    for (int i = 0; i < ord_len; ++i) {
        ord_digits[i] = rev[ord_len - 1 - i];
    }

    char stack_tmp[512];
    std::vector<char> heap_tmp;
    FastCharSink sink{ stack_tmp, sizeof(stack_tmp), 0, &heap_tmp, false };
    sink.append("%SEQ%\x07" "fmt\x07(", 11u);
    sink.append(fmt_cstr, fmt_len);
    sink.append("\x07)\x07" "num\x07(", 8u);
    sink.append(ord_digits, static_cast<size_t>(ord_len));
    sink.append("\x07" ")", 2u);

    const uint32_t total_len = static_cast<uint32_t>(sink.len);
    if (fn_hash) {
        return fn_hash(0u, sink.data(), total_len);
    }
    return s7m4_pdx_murmur3_32(0u, sink.data(), total_len);
}

// Check if `pname` is a clean non-literal `%SEQ%` name matching `fmt_cstr[0..fmt_len-1]`
// and extract its ordinal in [1, 999]. Sets `*out_needs_literal_hash = true` if `pname`
// or any nested child carries `is_literal != 0` so literal collision checks run identically.
int32_t classify_seq_army_name(
    const S7mPersistentName* pname,
    const char*              fmt_cstr,
    size_t                   fmt_len,
    bool*                    out_needs_literal_hash) noexcept
{
    *out_needs_literal_hash = false;
    if (!pname) return 0;

    if (pname->is_literal != 0) {
        *out_needs_literal_hash = true;
        return 0;
    }

    // Fast non-literal structural rejection: cand has key == "%SEQ%" (size == 5) and 2 params.
    if (pname->key.size != 5u || pname->params_size != 2 || !pname->params_data) {
        // Could any non-literal child carry is_literal != 0 inside another structure?
        // In 0x003e92a0, non-literal top-level compares key.size == 5 && memcmp("%SEQ%")
        // BEFORE inspecting params, so any non-literal top-level with key != "%SEQ%" or
        // params_size != 2 ALWAYS returns false in 0x003e92a0 regardless of hash!
        return 0;
    }

    const char* const kstr = pname->key.c_str();
    if (!kstr || std::memcmp(kstr, "%SEQ%", 5u) != 0) {
        return 0;
    }

    const S7mPersistentNameParam& p0 = pname->params_data[0];
    const S7mPersistentNameParam& p1 = pname->params_data[1];

    if (p0.param_key.size != 3u || !p0.param_key.c_str() ||
        std::memcmp(p0.param_key.c_str(), "fmt", 3u) != 0 || !p0.param_val) {
        return 0;
    }
    if (p1.param_key.size != 3u || !p1.param_key.c_str() ||
        std::memcmp(p1.param_key.c_str(), "num", 3u) != 0 || !p1.param_val) {
        return 0;
    }

    const S7mPersistentName* const v0 = p0.param_val;
    const S7mPersistentName* const v1 = p1.param_val;
    if (v0->is_literal != 0 || v1->is_literal != 0) {
        *out_needs_literal_hash = true;
        return 0;
    }

    if (v0->params_size != 0 || v0->key.size != fmt_len) {
        return 0;
    }
    if (fmt_len > 0) {
        const char* const v0_str = v0->key.c_str();
        if (!v0_str || std::memcmp(v0_str, fmt_cstr, fmt_len) != 0) {
            return 0;
        }
    }

    if (v1->params_size != 0) {
        return 0;
    }
    const char* const v1_str = v1->key.c_str();
    if (!v1_str) return 0;
    return s7m4_parse_ordinal_1_to_999(v1_str, static_cast<size_t>(v1->key.size));
}

// ============================================================================
// Detour 1 (S7M3): CColony::UpdateDefenseArmies (0x00a55c10)
// ============================================================================

struct UniqueColonySpecies {
    void*   species_ptr;
    void*   first_pg_ptr;
    int32_t total_pop_size;
};

void verify_s7m3_steady_skip(void* colony, uint8_t can_spawn, uint8_t arg2) {
    const auto* col = static_cast<const uint8_t*>(colony);
    const int32_t def_cnt_before = *reinterpret_cast<const int32_t*>(col + 0xf4u);
    const uint32_t* const def_arr_before = *reinterpret_cast<const uint32_t* const*>(col + 0xe8u);

    std::vector<uint32_t> handles_before;
    std::vector<int64_t>  hp_before;
    if (def_cnt_before > 0 && def_arr_before) {
        handles_before.assign(def_arr_before, def_arr_before + def_cnt_before);
        hp_before.resize(static_cast<size_t>(def_cnt_before), 0);
        for (int32_t j = 0; j < def_cnt_before; ++j) {
            const auto* army = static_cast<const uint8_t*>(resolve_entity_pool_handle(
                army_rva::kGblArmyPool, army_rva::kGblNullArmy, handles_before[static_cast<size_t>(j)], 0x10u));
            hp_before[static_cast<size_t>(j)] = army ? *reinterpret_cast<const int64_t*>(army + 0x140u) : 0;
        }
    }

    const uint32_t rng_before = *reinterpret_cast<const uint32_t*>(
        g_exe_base + army_rva::kGblGlobalRngCount);
    const uint8_t* const gs = *reinterpret_cast<const uint8_t* const*>(
        g_exe_base + army_rva::kGblGameState);
    const uint32_t fb_id_before = gs ? *reinterpret_cast<const uint32_t*>(gs + 0x1f44u) : 0u;

    g_orig_colony_update_def_armies(colony, can_spawn, arg2);

    const int32_t def_cnt_after = *reinterpret_cast<const int32_t*>(col + 0xf4u);
    const uint32_t* const def_arr_after = *reinterpret_cast<const uint32_t* const*>(col + 0xe8u);
    const uint32_t rng_after = *reinterpret_cast<const uint32_t*>(
        g_exe_base + army_rva::kGblGlobalRngCount);
    const uint32_t fb_id_after = gs ? *reinterpret_cast<const uint32_t*>(gs + 0x1f44u) : 0u;

    bool ok = (def_cnt_after == def_cnt_before) &&
              (rng_after == rng_before) &&
              (fb_id_after == fb_id_before);
    if (ok && def_cnt_after > 0) {
        if (!def_arr_after) {
            ok = false;
        } else {
            for (int32_t j = 0; j < def_cnt_after; ++j) {
                if (def_arr_after[j] != handles_before[static_cast<size_t>(j)]) {
                    ok = false;
                    break;
                }
                const auto* army = static_cast<const uint8_t*>(resolve_entity_pool_handle(
                    army_rva::kGblArmyPool, army_rva::kGblNullArmy, def_arr_after[j], 0x10u));
                const int64_t hp_now = army ? *reinterpret_cast<const int64_t*>(army + 0x140u) : 0;
                if (hp_now != hp_before[static_cast<size_t>(j)]) {
                    ok = false;
                    break;
                }
            }
        }
    }

    g_verify_checks.fetch_add(1u, std::memory_order_relaxed);
    if (!ok) {
        g_verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
        s7m_logf("[S7M3 VERIFY MISMATCH] colony=%p def=%d->%d rng=%u->%u fb=%u->%u\n",
                 colony, def_cnt_before, def_cnt_after, rng_before, rng_after, fb_id_before, fb_id_after);
    }
}

void __fastcall hk_colony_update_defense_armies(void* colony, uint8_t can_spawn, uint8_t arg2) {
    g_s7m3_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!colony) {
        g_orig_colony_update_def_armies(colony, can_spawn, arg2);
        return;
    }

    const auto* col = static_cast<const uint8_t*>(colony);
    const int32_t def_count = *reinterpret_cast<const int32_t*>(col + 0xf4u);
    if (def_count < 0 || def_count > 4096) {
        g_s7m3_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        g_orig_colony_update_def_armies(colony, can_spawn, arg2);
        return;
    }

    // Step A: Desired defense army quota (0x00ef7ee0)
    const int32_t quota = g_fn_get_max_def_armies(colony);
    if (quota <= 0) {
        if (def_count == 0) {
            g_s7m3_zero_quota_skips.fetch_add(1u, std::memory_order_relaxed);
            if (g_verify) {
                verify_s7m3_steady_skip(colony, can_spawn, arg2);
            }
            return;
        }
        // Existing defense armies need to be cleared via 0x00ef8580 -> delegate to Vanilla.
        g_s7m3_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        g_orig_colony_update_def_armies(colony, can_spawn, arg2);
        return;
    }

    if (quota > 2048) {
        g_s7m3_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        g_orig_colony_update_def_armies(colony, can_spawn, arg2);
        return;
    }

    const int32_t pg_count = *reinterpret_cast<const int32_t*>(col + 0x2cu);
    const uint32_t* const pg_handles = *reinterpret_cast<const uint32_t* const*>(col + 0x20u);
    if (pg_count < 0 || (pg_count > 0 && !pg_handles) || pg_count > 16384) {
        g_s7m3_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        g_orig_colony_update_def_armies(colony, can_spawn, arg2);
        return;
    }

    if (pg_count == 0) {
        if (def_count == 0) {
            g_s7m3_steady_skips.fetch_add(1u, std::memory_order_relaxed);
            if (g_verify) {
                verify_s7m3_steady_skip(colony, can_spawn, arg2);
            }
            return;
        }
        g_s7m3_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        g_orig_colony_update_def_armies(colony, can_spawn, arg2);
        return;
    }

    // Resolve colony owner country ONCE instead of pg_count + 1 times.
    void* const owner_country = resolve_colony_owner_country(col);
    const bool owner_valid = owner_country &&
        call_vfn_is_valid(static_cast<const uint8_t*>(owner_country) + 0x18u);
    if (!owner_valid) {
        if (def_count == 0) {
            g_s7m3_steady_skips.fetch_add(1u, std::memory_order_relaxed);
            if (g_verify) {
                verify_s7m3_steady_skip(colony, can_spawn, arg2);
            }
            return;
        }
        g_s7m3_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        g_orig_colony_update_def_armies(colony, can_spawn, arg2);
        return;
    }

    const PopSpawnedArmyTypeCache* const db_cache = get_pop_spawned_army_types();
    if (!db_cache) {
        g_s7m3_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        g_orig_colony_update_def_armies(colony, can_spawn, arg2);
        return;
    }

    const bool can_dedup_by_species = !db_cache->has_pop_scope_modifier;
    const bool perf_active = (*reinterpret_cast<const uint8_t*>(
        g_exe_base + army_rva::kGblPerfActive1) != 0);
    void* const rules_ptr = *reinterpret_cast<void* const*>(g_exe_base + army_rva::kGblRules);

    g_s7m3_pop_groups_seen.fetch_add(static_cast<uint64_t>(pg_count), std::memory_order_relaxed);

    constexpr size_t kStackBucketCap = 64u;
    S7mArmyWeightBucket stack_buckets[kStackBucketCap];
    std::vector<S7mArmyWeightBucket> heap_buckets;
    S7mArmyWeightBucket* buckets_ptr = stack_buckets;
    size_t num_buckets = 0;
    int32_t total_weight = 0;

    auto add_i32_wrap = [](int32_t lhs, int32_t rhs) noexcept -> int32_t {
        return static_cast<int32_t>(static_cast<uint32_t>(lhs) + static_cast<uint32_t>(rhs));
    };

    auto add_to_bucket = [&](const void* army_type, uint32_t sp_id, int32_t pop_sz) {
        for (size_t b = 0; b < num_buckets; ++b) {
            if (buckets_ptr[b].army_type == army_type && buckets_ptr[b].species_id == sp_id) {
                buckets_ptr[b].weight = add_i32_wrap(buckets_ptr[b].weight, pop_sz);
                total_weight          = add_i32_wrap(total_weight, pop_sz);
                return;
            }
        }
        if (num_buckets == kStackBucketCap && buckets_ptr == stack_buckets) {
            heap_buckets.assign(stack_buckets, stack_buckets + kStackBucketCap);
            heap_buckets.reserve(128u);
        }
        if (!heap_buckets.empty()) {
            heap_buckets.push_back(S7mArmyWeightBucket{ pop_sz, army_type, sp_id });
            buckets_ptr = heap_buckets.data();
            num_buckets = heap_buckets.size();
        } else {
            stack_buckets[num_buckets++] = S7mArmyWeightBucket{ pop_sz, army_type, sp_id };
        }
        total_weight = add_i32_wrap(total_weight, pop_sz);
    };

    if (can_dedup_by_species) {
        // Group all pop_groups on this colony by resolved CSpecies* in exact first-encounter order.
        constexpr size_t kStackSpCap = 64u;
        UniqueColonySpecies stack_sp[kStackSpCap];
        std::vector<UniqueColonySpecies> heap_sp;
        UniqueColonySpecies* sp_arr = stack_sp;
        size_t num_sp = 0;

        for (int32_t i = 0; i < pg_count; ++i) {
            void* const pg = resolve_entity_pool_handle(
                army_rva::kGblPopGroupPool, army_rva::kGblNullPopGroup, pg_handles[i], 0x10u);
            const auto* pg_bytes = static_cast<const uint8_t*>(pg);
            const uint32_t sp_h = *reinterpret_cast<const uint32_t*>(pg_bytes + 0x198u);
            void* const sp = resolve_entity_pool_handle(
                army_rva::kGblSpeciesPool, army_rva::kGblNullSpecies, sp_h, 0x10u);
            const int32_t pop_sz = *reinterpret_cast<const int32_t*>(pg_bytes + 0x3d0u);

            bool found = false;
            for (size_t u = 0; u < num_sp; ++u) {
                if (sp_arr[u].species_ptr == sp) {
                    sp_arr[u].total_pop_size = add_i32_wrap(sp_arr[u].total_pop_size, pop_sz);
                    found = true;
                    break;
                }
            }
            if (!found) {
                if (num_sp == kStackSpCap && sp_arr == stack_sp) {
                    heap_sp.assign(stack_sp, stack_sp + kStackSpCap);
                    heap_sp.reserve(128u);
                }
                if (!heap_sp.empty()) {
                    heap_sp.push_back(UniqueColonySpecies{ sp, pg, pop_sz });
                    sp_arr = heap_sp.data();
                    num_sp = heap_sp.size();
                } else {
                    stack_sp[num_sp++] = UniqueColonySpecies{ sp, pg, pop_sz };
                }
            }
        }

        g_s7m3_unique_species_eval.fetch_add(num_sp, std::memory_order_relaxed);

        for (size_t u = 0; u < num_sp; ++u) {
            void* const sp = sp_arr[u].species_ptr;
            if (!g_fn_can_species_spawn_def(rules_ptr, owner_country, sp)) {
                continue;
            }
            void* const best_at = !perf_active
                ? eval_best_defense_army_type_fast(colony, owner_country, sp, *db_cache)
                : g_fn_get_best_def_army_for_pop(colony, sp_arr[u].first_pg_ptr);
            if (!call_vfn_is_valid(best_at)) {
                continue;
            }
            const uint32_t sp_id = *reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(sp) + 0x10u);
            add_to_bucket(best_at, sp_id, sp_arr[u].total_pop_size);
        }
    } else {
        // Modded pop-scoped spawn_chance modifier fallback: evaluate per pop_group.
        g_s7m3_unique_species_eval.fetch_add(static_cast<uint64_t>(pg_count), std::memory_order_relaxed);
        for (int32_t i = 0; i < pg_count; ++i) {
            void* const pg = resolve_entity_pool_handle(
                army_rva::kGblPopGroupPool, army_rva::kGblNullPopGroup, pg_handles[i], 0x10u);
            const auto* pg_bytes = static_cast<const uint8_t*>(pg);
            const uint32_t sp_h = *reinterpret_cast<const uint32_t*>(pg_bytes + 0x198u);
            void* const sp = resolve_entity_pool_handle(
                army_rva::kGblSpeciesPool, army_rva::kGblNullSpecies, sp_h, 0x10u);
            if (!g_fn_can_species_spawn_def(rules_ptr, owner_country, sp)) {
                continue;
            }
            void* const best_at = g_fn_get_best_def_army_for_pop(colony, pg);
            if (!call_vfn_is_valid(best_at)) {
                continue;
            }
            const uint32_t sp_id = *reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(sp) + 0x10u);
            const int32_t pop_sz = *reinterpret_cast<const int32_t*>(pg_bytes + 0x3d0u);
            add_to_bucket(best_at, sp_id, pop_sz);
        }
    }

    // Step C: Exact proportional quota allocation
    constexpr size_t kStackSlotCap = 128u;
    S7mArmyWeightBucket stack_slots[kStackSlotCap];
    std::vector<S7mArmyWeightBucket> heap_slots;
    S7mArmyWeightBucket* selected_ptr = stack_slots;
    if (static_cast<size_t>(quota) > kStackSlotCap) {
        heap_slots.resize(static_cast<size_t>(quota));
        selected_ptr = heap_slots.data();
    }
    const size_t num_selected = s7m3_select_quota_slots(
        buckets_ptr, num_buckets, total_weight, quota, selected_ptr);

    // Step D + E: Read existing colony defense armies and check steady-state equivalence
    const uint32_t* const def_handles = *reinterpret_cast<const uint32_t* const*>(col + 0xe8u);
    if (def_count > 0 && !def_handles) {
        g_s7m3_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        g_orig_colony_update_def_armies(colony, can_spawn, arg2);
        return;
    }

    S7mExistingArmySlot stack_existing[kStackSlotCap];
    std::vector<S7mExistingArmySlot> heap_existing;
    S7mExistingArmySlot* existing_ptr = stack_existing;
    if (static_cast<size_t>(def_count) > kStackSlotCap) {
        heap_existing.resize(static_cast<size_t>(def_count));
        existing_ptr = heap_existing.data();
    }

    for (int32_t j = 0; j < def_count; ++j) {
        const auto* army_bytes = static_cast<const uint8_t*>(resolve_entity_pool_handle(
            army_rva::kGblArmyPool, army_rva::kGblNullArmy, def_handles[j], 0x10u));
        const void* const at = *reinterpret_cast<const void* const*>(army_bytes + 0x138u);
        const uint32_t army_sp_h = *reinterpret_cast<const uint32_t*>(army_bytes + 0x168u);
        const auto* army_sp = static_cast<const uint8_t*>(resolve_entity_pool_handle(
            army_rva::kGblSpeciesPool, army_rva::kGblNullSpecies, army_sp_h, 0x10u));
        const uint32_t army_sp_id = *reinterpret_cast<const uint32_t*>(army_sp + 0x10u);
        existing_ptr[j] = S7mExistingArmySlot{ at, army_sp_id };
    }

    if (s7m3_is_garrison_steady_state(
            selected_ptr, num_selected, existing_ptr, static_cast<size_t>(def_count), can_spawn != 0)) {
        g_s7m3_steady_skips.fetch_add(1u, std::memory_order_relaxed);
        if (g_verify) {
            verify_s7m3_steady_skip(colony, can_spawn, arg2);
        }
        return;
    }

    // Any spawn or TBK kill required -> delegate 100% to Vanilla for exact PRNG & ID order.
    g_s7m3_fallbacks.fetch_add(1u, std::memory_order_relaxed);
    g_orig_colony_update_def_armies(colony, can_spawn, arg2);
}

// ============================================================================
// Detour 2 (S7M4a): CNamelist::GenerateSequentialArmyName (0x0050dea0)
// ============================================================================

const uint8_t* lookup_namelist_army_entry(const uint8_t* namelist, const void* tag) noexcept {
    const char* target_str = "";
    size_t      target_len = 0;
    if (tag) {
        const auto* tag_key = reinterpret_cast<const S7mPdxString*>(
            static_cast<const uint8_t*>(tag) + 0x10u);
        const char* const s = tag_key->c_str();
        if (s) {
            target_str = s;
            target_len = std::strlen(s);
        }
    }

    const int32_t count = *reinterpret_cast<const int32_t*>(namelist + 0x194u);
    const uint8_t* const entries = *reinterpret_cast<const uint8_t* const*>(namelist + 0x188u);
    if (count > 0 && entries) {
        for (int32_t i = 0; i < count; ++i) {
            const uint8_t* const e = entries + static_cast<size_t>(i) * 0x78u;
            const auto* e_key = reinterpret_cast<const S7mPdxString*>(e);
            if (e_key->size == target_len) {
                const char* const es = e_key->c_str();
                if (target_len == 0 || (es && std::memcmp(es, target_str, target_len) == 0)) {
                    return e;
                }
            }
        }
    }
    return namelist + 0x198u; // default_entry
}

void* __fastcall hk_namelist_gen_seq_army_name(
    void*       self_unused,
    void*       out_pname,
    void*       country,
    const void* tag)
{
    g_s7m4a_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!out_pname || !country) {
        g_s7m4a_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        return g_orig_namelist_gen_seq_name(self_unused, out_pname, country, tag);
    }

    const auto* country_bytes = static_cast<const uint8_t*>(country);
    const auto* namelist = *reinterpret_cast<const uint8_t* const*>(country_bytes + 0x1fa0u);
    if (!namelist || !call_vfn_is_valid(namelist)) {
        g_s7m4a_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        return g_orig_namelist_gen_seq_name(self_unused, out_pname, country, tag);
    }

    const uint8_t* const entry = lookup_namelist_army_entry(namelist, tag);
    const auto* seq_fmt = reinterpret_cast<const S7mPdxString*>(entry + 0x48u);
    if (seq_fmt->size == 0) {
        // Empty sequential format falls through to 0x0050d9f0 random name + GlobalRNG.
        g_s7m4a_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        return g_orig_namelist_gen_seq_name(self_unused, out_pname, country, tag);
    }

    const char* const fmt_cstr = seq_fmt->c_str();
    if (!fmt_cstr) {
        g_s7m4a_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        return g_orig_namelist_gen_seq_name(self_unused, out_pname, country, tag);
    }
    const size_t fmt_len = std::strlen(fmt_cstr);

    const int32_t army_count = *reinterpret_cast<const int32_t*>(country_bytes + 0x2b74u);
    const uint32_t* const army_handles = *reinterpret_cast<const uint32_t* const*>(country_bytes + 0x2b68u);
    if (army_count < 0 || (army_count > 0 && !army_handles)) {
        g_s7m4a_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        return g_orig_namelist_gen_seq_name(self_unused, out_pname, country, tag);
    }

    // Build 1,024-bit occupancy bitset for ordinals 1..999 in a single zero-alloc pass.
    uint64_t used_bits[16] = {};
    used_bits[0]  = 1ULL;                            // Ordinal 0 is invalid (1..999 only)
    used_bits[15] = ~((1ULL << 40u) - 1ULL);         // Ordinals 1000..1023 are invalid

    std::vector<uint32_t> literal_hashes;
    char stack_lit[512];
    std::vector<char> heap_lit;

    if (army_count > 0) {
        g_s7m4a_armies_scanned.fetch_add(static_cast<uint64_t>(army_count), std::memory_order_relaxed);
    }

    for (int32_t i = 0; i < army_count; ++i) {
        const auto* army_bytes = static_cast<const uint8_t*>(resolve_entity_pool_handle(
            army_rva::kGblArmyPool, army_rva::kGblNullArmy, army_handles[i], 0x10u));
        const auto* ap = reinterpret_cast<const S7mPersistentName*>(army_bytes + 0xe0u);

        bool needs_lit_hash = false;
        const int32_t ord = classify_seq_army_name(ap, fmt_cstr, fmt_len, &needs_lit_hash);
        if (ord >= 1 && ord <= 999) {
            used_bits[static_cast<uint32_t>(ord) >> 6u] |= (1ULL << (static_cast<uint32_t>(ord) & 63u));
        } else if (needs_lit_hash) {
            FastCharSink sink{ stack_lit, sizeof(stack_lit), 0, &heap_lit, false };
            if (!serialize_pname_into_sink(ap, sink, 0, 32)) {
                g_s7m4a_fallbacks.fetch_add(1u, std::memory_order_relaxed);
                return g_orig_namelist_gen_seq_name(self_unused, out_pname, country, tag);
            }
            const uint32_t lh = g_fn_pdx_murmur3_32(
                0u, sink.data(), static_cast<uint32_t>(sink.len));
            literal_hashes.push_back(lh);
        }
    }

    const int32_t chosen_ordinal = s7m4_find_lowest_unused_ordinal_bits(used_bits);
    if (chosen_ordinal < 1 || chosen_ordinal > 999) {
        // All 999 sequential ordinals are simultaneously alive -> fallback to 0x0050d9f0.
        g_s7m4a_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        return g_orig_namelist_gen_seq_name(self_unused, out_pname, country, tag);
    }

    if (!literal_hashes.empty()) {
        const uint32_t cand_h = hash_seq_candidate_serialized(
            fmt_cstr, fmt_len, chosen_ordinal, g_fn_pdx_murmur3_32);
        for (const uint32_t lh : literal_hashes) {
            if (lh == cand_h) {
                g_s7m4a_fallbacks.fetch_add(1u, std::memory_order_relaxed);
                return g_orig_namelist_gen_seq_name(self_unused, out_pname, country, tag);
            }
        }
    }

    // Construct the winning CPersistentName directly into out_pname via 0x00505820.
    g_fn_seq_fmt_build_pname(seq_fmt, out_pname, chosen_ordinal);
    g_s7m4a_bitset_hits.fetch_add(1u, std::memory_order_relaxed);

    if (g_verify) {
        alignas(16) uint8_t ref_pname_storage[sizeof(S7mPersistentName)] = {};
        const uint32_t rng_before = *reinterpret_cast<const uint32_t*>(
            g_exe_base + army_rva::kGblGlobalRngCount);
        g_orig_namelist_gen_seq_name(self_unused, ref_pname_storage, country, tag);
        const uint32_t rng_after = *reinterpret_cast<const uint32_t*>(
            g_exe_base + army_rva::kGblGlobalRngCount);

        const bool eq = (rng_before == rng_after) &&
                        (g_fn_pname_equals(out_pname, ref_pname_storage) != 0);
        g_verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (!eq) {
            g_verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            s7m_logf("[S7M4a VERIFY MISMATCH] country=%p fmt='%s' ord=%d rng=%u->%u\n",
                     country, fmt_cstr, chosen_ordinal, rng_before, rng_after);
            g_fn_pname_destruct(out_pname);
            g_fn_pname_move_construct(out_pname, ref_pname_storage);
        }
        g_fn_pname_destruct(ref_pname_storage);
    }

    return out_pname;
}

// ============================================================================
// Detour 3 (S7M4b): CPersistentName::GetSerializedString (0x003ebe80)
// ============================================================================

void* __fastcall hk_persistent_name_get_string(const void* pname_raw, void* out_str_raw) {
    if (tls_in_pname_verify) {
        return g_orig_pname_get_string(pname_raw, out_str_raw);
    }

    g_s7m4b_calls.fetch_add(1u, std::memory_order_relaxed);
    if (!pname_raw || !out_str_raw) {
        g_s7m4b_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        return g_orig_pname_get_string(pname_raw, out_str_raw);
    }

    const auto* pname   = static_cast<const S7mPersistentName*>(pname_raw);
    auto*       out_str = static_cast<S7mPdxString*>(out_str_raw);

    char stack_buf[512];
    std::vector<char> heap_buf;
    FastCharSink sink{ stack_buf, sizeof(stack_buf), 0, &heap_buf, false };

    if (!serialize_pname_into_sink(pname, sink, 0, 32)) {
        g_s7m4b_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        return g_orig_pname_get_string(pname_raw, out_str_raw);
    }

    init_empty_pdx_string(out_str);
    if (sink.len > 0) {
        g_fn_pdx_string_assign(out_str, sink.data(), sink.len);
    }
    g_s7m4b_fast_hits.fetch_add(1u, std::memory_order_relaxed);

    if (g_verify) {
        S7mPdxString ref_str;
        init_empty_pdx_string(&ref_str);
        tls_in_pname_verify = true;
        g_orig_pname_get_string(pname_raw, &ref_str);
        tls_in_pname_verify = false;

        const char* const fast_c = out_str->c_str();
        const char* const ref_c  = ref_str.c_str();
        const bool match = (out_str->size == ref_str.size) &&
                           fast_c && ref_c &&
                           (std::memcmp(fast_c, ref_c, static_cast<size_t>(ref_str.size) + 1u) == 0);

        g_verify_checks.fetch_add(1u, std::memory_order_relaxed);
        if (!match) {
            g_verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
            s7m_logf("[S7M4b VERIFY MISMATCH] fast_len=%llu ref_len=%llu\n",
                     static_cast<unsigned long long>(out_str->size),
                     static_cast<unsigned long long>(ref_str.size));
            g_fn_pdx_string_clear(out_str);
            g_fn_pdx_string_assign(out_str, ref_c ? ref_c : "", static_cast<size_t>(ref_str.size));
        }
        g_fn_pdx_string_clear(&ref_str);
    }

    return out_str;
}

} // namespace

// ============================================================================
// Public Testable Algorithmic Kernels
// ============================================================================

size_t get_s7m_army_verify_table(const S7mArmyVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kS7mArmyVerifyTable;
    }
    return sizeof(kS7mArmyVerifyTable) / sizeof(kS7mArmyVerifyTable[0]);
}

int64_t s7m_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    constexpr uint64_t kHalfBias = 0x00000000B504F333ULL; // 3,037,000,499
    constexpr uint64_t kFullSpan = 0x000000016A09E666ULL; // 6,074,000,998
    if ((static_cast<uint64_t>(a) + kHalfBias) <= kFullSpan &&
        (static_cast<uint64_t>(b) + kHalfBias) <= kFullSpan) {
        return (a * b) / 100000LL;
    }
    const int64_t hi  = (b < a) ? a : b;
    const int64_t lo  = (b > a) ? a : b;
    const int64_t q   = hi / 100000LL;
    const int64_t rem = hi - q * 100000LL;
    return q * lo + (rem * lo) / 100000LL;
}

size_t s7m3_select_quota_slots(
    S7mArmyWeightBucket* buckets,
    size_t               num_buckets,
    int32_t              total_weight,
    int32_t              quota,
    S7mArmyWeightBucket* out_slots) noexcept
{
    if (quota <= 0 || num_buckets == 0 || !buckets || !out_slots) {
        return 0;
    }
    const int32_t step = total_weight / quota;
    size_t written = 0;

    for (int32_t rem = quota; rem > 0; --rem) {
        S7mArmyWeightBucket* best = &buckets[0];
        for (size_t i = 1; i < num_buckets; ++i) {
            if (best->weight < buckets[i].weight) {
                best = &buckets[i];
            }
        }
        if (best->weight > 0) {
            out_slots[written++] = *best;
            best->weight = (best->weight > step) ? (best->weight - step) : 0;
        }
    }
    return written;
}

bool s7m3_is_garrison_steady_state(
    S7mArmyWeightBucket*       selected_slots,
    size_t                     num_selected,
    const S7mExistingArmySlot* existing_armies,
    size_t                     num_existing,
    bool                       can_spawn) noexcept
{
    size_t matched_count = 0;
    for (size_t j = 0; j < num_existing; ++j) {
        bool matched = false;
        for (size_t k = 0; k < num_selected; ++k) {
            if (selected_slots[k].weight > 0 &&
                existing_armies[j].army_type == selected_slots[k].army_type &&
                existing_armies[j].species_id == selected_slots[k].species_id) {
                selected_slots[k].weight = 0;
                ++matched_count;
                matched = true;
                break;
            }
        }
        if (!matched) {
            // Vanilla marks the first unmatched existing defense army TBK (hp = 0).
            return false;
        }
    }

    if (can_spawn && matched_count < num_selected) {
        // Vanilla spawns new defense armies for every remaining slot with weight > 0.
        return false;
    }
    return true;
}

bool s7m4_serialize_persistent_name(
    const S7mPersistentName* pname,
    std::vector<char>&       out_buf,
    int                      max_depth)
{
    out_buf.clear();
    char stack_buf[512];
    std::vector<char> heap_buf;
    FastCharSink sink{ stack_buf, sizeof(stack_buf), 0, &heap_buf, false };
    if (!serialize_pname_into_sink(pname, sink, 0, max_depth)) {
        return false;
    }
    const char* const d = sink.data();
    out_buf.assign(d, d + sink.len);
    return true;
}

uint32_t s7m4_pdx_murmur3_32(uint32_t seed, const char* data, uint32_t len) noexcept {
    uint32_t h = seed;
    const auto* bytes = reinterpret_cast<const uint8_t*>(data);
    const uint32_t nblocks = len >> 2u;

    for (uint32_t i = 0; i < nblocks; ++i) {
        uint32_t k = 0;
        std::memcpy(&k, bytes + static_cast<size_t>(i) * 4u, sizeof(uint32_t));
        k *= 0xcc9e2d51u;
        k = _rotl(k, 15);
        k *= 0x1b873593u;
        h ^= k;
        h = _rotl(h, 13);
        h = (h + 0xfaddaf14u) * 5u; // h * 5 + 0xe6546b64
    }

    const uint8_t* const tail = bytes + static_cast<size_t>(nblocks) * 4u;
    uint32_t k1 = 0;
    switch (len & 3u) {
        case 3u: k1 ^= static_cast<uint32_t>(tail[2]) << 16u; [[fallthrough]];
        case 2u: k1 ^= static_cast<uint32_t>(tail[1]) << 8u;  [[fallthrough]];
        case 1u:
            k1 ^= static_cast<uint32_t>(tail[0]);
            k1 *= 0xcc9e2d51u;
            k1 = _rotl(k1, 15);
            k1 *= 0x1b873593u;
            h ^= k1;
            break;
        default:
            break;
    }

    h ^= len;
    h ^= (h >> 16u);
    h *= 0x85ebca6bu;
    h ^= (h >> 13u);
    h *= 0xc2b2ae35u;
    h ^= (h >> 16u);
    return h;
}

int32_t s7m4_parse_ordinal_1_to_999(const char* s, size_t len) noexcept {
    if (!s || len == 0 || len > 3u) {
        return 0;
    }
    if (s[0] < '1' || s[0] > '9') {
        return 0;
    }
    int32_t val = static_cast<int32_t>(s[0] - '0');
    for (size_t i = 1; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return 0;
        }
        val = val * 10 + static_cast<int32_t>(s[i] - '0');
    }
    return (val >= 1 && val <= 999) ? val : 0;
}

int32_t s7m4_find_lowest_unused_ordinal_bits(const uint64_t used_bits[16]) noexcept {
    if (!used_bits) return 0;
    for (uint32_t w = 0; w < 16u; ++w) {
        uint64_t occupied = used_bits[w];
        if (w == 0u) {
            occupied |= 1ULL; // Ordinal 0 is never used
        } else if (w == 15u) {
            occupied |= ~((1ULL << 40u) - 1ULL); // Ordinals 1000..1023 are out of [1, 999]
        }
        const uint64_t free_mask = ~occupied;
        if (free_mask != 0ULL) {
            unsigned long bit = 0;
            _BitScanForward64(&bit, free_mask);
            const int32_t ord = static_cast<int32_t>((w << 6u) + static_cast<uint32_t>(bit));
            return (ord >= 1 && ord <= 999) ? ord : 0;
        }
    }
    return 0;
}

int32_t s7m4_scan_owned_armies_for_ordinal(
    const S7mPersistentName* const* army_names,
    size_t                          army_count,
    const char*                     fmt_cstr,
    size_t                          fmt_len)
{
    if (!fmt_cstr && fmt_len > 0) return 0;

    uint64_t used_bits[16] = {};
    used_bits[0]  = 1ULL;
    used_bits[15] = ~((1ULL << 40u) - 1ULL);

    std::vector<uint32_t> literal_hashes;
    char stack_lit[512];
    std::vector<char> heap_lit;

    for (size_t i = 0; i < army_count; ++i) {
        const S7mPersistentName* const ap = army_names ? army_names[i] : nullptr;
        if (!ap) continue;
        bool needs_lit_hash = false;
        const int32_t ord = classify_seq_army_name(ap, fmt_cstr ? fmt_cstr : "", fmt_len, &needs_lit_hash);
        if (ord >= 1 && ord <= 999) {
            used_bits[static_cast<uint32_t>(ord) >> 6u] |= (1ULL << (static_cast<uint32_t>(ord) & 63u));
        } else if (needs_lit_hash) {
            FastCharSink sink{ stack_lit, sizeof(stack_lit), 0, &heap_lit, false };
            if (!serialize_pname_into_sink(ap, sink, 0, 32)) {
                return 0;
            }
            literal_hashes.push_back(
                s7m4_pdx_murmur3_32(0u, sink.data(), static_cast<uint32_t>(sink.len)));
        }
    }

    const int32_t chosen = s7m4_find_lowest_unused_ordinal_bits(used_bits);
    if (chosen < 1 || chosen > 999) {
        return 0;
    }

    if (!literal_hashes.empty()) {
        const uint32_t cand_h = hash_seq_candidate_serialized(
            fmt_cstr ? fmt_cstr : "", fmt_len, chosen, nullptr);
        for (const uint32_t lh : literal_hashes) {
            if (lh == cand_h) {
                return 0; // Signal fallback to exact localized literal equality check
            }
        }
    }
    return chosen;
}

// ============================================================================
// Stage 7A Slice 2 Module Init / Shutdown / JSON Telemetry
// ============================================================================

OptModuleResult init_s7m_army(const MtContext& ctx) {
    OptModuleResult res = {};
    res.name = "s7m_army";

    const bool master_on  = mts_env_bool(L"MTS_OPT_S7_MONTHLY", true);
    const bool monthly_on = mts_env_bool(L"MTS_OPT_S7_MONTHLY_ARMY", true);
    const bool slice_on   = mts_env_bool(L"MTS_OPT_S7M_ARMY", true);
    res.enabled           = master_on && monthly_on && slice_on;
    if (!res.enabled) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled via env");
        return res;
    }

    if (ctx.exe_base == 0) {
        std::snprintf(res.summary, sizeof(res.summary), "invalid exe_base=0");
        return res;
    }

    g_exe_base    = ctx.exe_base;
    g_log_fn      = ctx.log_fn;
    g_enabled     = true;
    g_opt_quota   = mts_env_bool(L"MTS_OPT_S7M_ARMY_QUOTA", true);
    g_opt_ordinal = mts_env_bool(L"MTS_OPT_S7M_ARMY_ORDINAL", true);
    g_verify      = mts_env_bool(L"MTS_S7_MONTHLY_VERIFY", false) ||
                    mts_env_bool(L"MTS_S7M_ARMY_VERIFY", false);

    // Bind audited read-only engine helpers
    g_fn_get_max_def_armies        = reinterpret_cast<GetMaxDefenseArmiesFn>(g_exe_base + army_rva::kFnGetMaxDefenseArmies);
    g_fn_get_best_def_army_for_pop = reinterpret_cast<GetBestDefArmyForPopFn>(g_exe_base + army_rva::kFnGetBestDefArmyForPop);
    g_fn_resolve_scope_owner_obj   = reinterpret_cast<ResolveScopeOwnerObjFn>(g_exe_base + army_rva::kFnResolveScopeOwnerObj);
    g_fn_can_species_spawn_def     = reinterpret_cast<CanSpeciesSpawnDefFn>(g_exe_base + army_rva::kFnCanSpeciesSpawnDef);
    g_fn_army_type_pot_country     = reinterpret_cast<ArmyTypePotCountryFn>(g_exe_base + army_rva::kFnArmyTypePotCountry);
    g_fn_army_type_pot_colony_sp   = reinterpret_cast<ArmyTypePotColonySpFn>(g_exe_base + army_rva::kFnArmyTypePotColonySp);
    g_fn_seq_fmt_build_pname       = reinterpret_cast<SeqFormatBuildPnameFn>(g_exe_base + army_rva::kFnSeqFormatBuildPname);
    g_fn_pdx_string_assign         = reinterpret_cast<PdxStringAssignFn>(g_exe_base + army_rva::kFnPdxStringAssign);
    g_fn_pdx_string_clear          = reinterpret_cast<PdxStringClearFn>(g_exe_base + army_rva::kFnPdxStringClear);
    g_fn_pname_move_construct      = reinterpret_cast<PnameMoveConstructFn>(g_exe_base + army_rva::kFnPnameMoveConstruct);
    g_fn_pname_destruct            = reinterpret_cast<PnameDestructFn>(g_exe_base + army_rva::kFnPnameDestruct);
    g_fn_pname_equals              = reinterpret_cast<PnameEqualsFn>(g_exe_base + army_rva::kFnPnameEquals);
    g_fn_pdx_murmur3_32            = reinterpret_cast<PdxMurmur3Seed32Fn>(g_exe_base + army_rva::kFnPdxMurmur3Seed32);

    const HookTxMark tx = mts_hook_tx_begin();

    if (g_opt_quota) {
        if (mts_install_detour(
                "S7M3_ColonyUpdateDefenseArmies",
                ctx.exe_base + army_rva::kColonyUpdateDefenseArmies,
                reinterpret_cast<void*>(&hk_colony_update_defense_armies),
                reinterpret_cast<void**>(&g_orig_colony_update_def_armies),
                kSigColonyUpdateDefenseArmies,
                sizeof(kSigColonyUpdateDefenseArmies))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    }

    if (g_opt_ordinal) {
        if (mts_install_detour(
                "S7M4a_NamelistGenSeqArmyName",
                ctx.exe_base + army_rva::kNamelistGenSeqArmyName,
                reinterpret_cast<void*>(&hk_namelist_gen_seq_army_name),
                reinterpret_cast<void**>(&g_orig_namelist_gen_seq_name),
                kSigNamelistGenSeqArmyName,
                sizeof(kSigNamelistGenSeqArmyName))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }

        if (mts_install_detour(
                "S7M4b_PersistentNameGetString",
                ctx.exe_base + army_rva::kPersistentNameGetString,
                reinterpret_cast<void*>(&hk_persistent_name_get_string),
                reinterpret_cast<void**>(&g_orig_pname_get_string),
                kSigPersistentNameGetString,
                sizeof(kSigPersistentNameGetString))) {
            ++res.hooks_ok;
        } else {
            ++res.hooks_failed;
        }
    }

    if (res.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_orig_colony_update_def_armies = nullptr;
        g_orig_namelist_gen_seq_name    = nullptr;
        g_orig_pname_get_string         = nullptr;
        g_opt_quota                     = false;
        g_opt_ordinal                   = false;
        res.hooks_ok                    = 0u;
    }

    res.installed = (res.hooks_ok > 0u) && (res.hooks_failed == 0u);
    g_installed   = res.installed;
    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "hooks=%u/%u quota=%d ordinal=%d verify=%d",
        res.hooks_ok,
        res.hooks_ok + res.hooks_failed,
        g_opt_quota ? 1 : 0,
        g_opt_ordinal ? 1 : 0,
        g_verify ? 1 : 0);
    return res;
}

void shutdown_s7m_army(bool process_terminating) {
    g_installed = false;
    g_enabled   = false;
    if (!process_terminating) {
        tls_army_db_cache.db_data_ptr = nullptr;
        tls_army_db_cache.db_count    = -1;
        tls_army_db_cache.pop_spawned_types.clear();
    }
}

void append_s7m_army_json(char* buf, size_t buf_cap, size_t* pos) {
    mts_json_appendf(
        buf,
        buf_cap,
        pos,
        "\"s7m_army\":{"
        "\"enabled\":%s,"
        "\"installed\":%s,"
        "\"verify\":%s,"
        "\"s7m3_calls\":%llu,"
        "\"s7m3_zero_quota_skips\":%llu,"
        "\"s7m3_steady_skips\":%llu,"
        "\"s7m3_fallbacks\":%llu,"
        "\"s7m3_pop_groups_seen\":%llu,"
        "\"s7m3_unique_species_eval\":%llu,"
        "\"s7m4a_calls\":%llu,"
        "\"s7m4a_bitset_hits\":%llu,"
        "\"s7m4a_fallbacks\":%llu,"
        "\"s7m4a_armies_scanned\":%llu,"
        "\"s7m4b_calls\":%llu,"
        "\"s7m4b_fast_hits\":%llu,"
        "\"s7m4b_fallbacks\":%llu,"
        "\"verify_checks\":%llu,"
        "\"verify_mismatches\":%llu"
        "}",
        g_enabled ? "true" : "false",
        g_installed ? "true" : "false",
        g_verify ? "true" : "false",
        static_cast<unsigned long long>(g_s7m3_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m3_zero_quota_skips.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m3_steady_skips.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m3_fallbacks.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m3_pop_groups_seen.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m3_unique_species_eval.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m4a_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m4a_bitset_hits.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m4a_fallbacks.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m4a_armies_scanned.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m4b_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m4b_fast_hits.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_s7m4b_fallbacks.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_verify_checks.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_verify_mismatches.load(std::memory_order_relaxed)));
}

} // namespace mts::s7m
