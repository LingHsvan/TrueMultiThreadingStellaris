#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace mts::s7m {

// ============================================================================
// Stage 7A Slice 2 (S7M3 + S7M4): Colony Defense-Army Quota Fast-Match &
// Sequential Army Ordinal Bitset + Single-Pass PersistentName Serializer
// ============================================================================
// Audited against Stellaris v4.6.2 "Corona Borealis" (9281),
// ImageBase 0x140000000, TimeDateStamp 0x6b12a621.
//
// Three surgical, 100.000% bit-exact .pdata-ENTRY detours (zero RVA overlap
// with Stages 3A-6 and sibling Stage 7A slices):
//
//   S7M3  (0x00a55c10 — CColony::UpdateDefenseArmies):
//     - O(1) immediate fast-return when desired defense-army quota <= 0 or
//       colony pop_groups is empty and existing defense_armies == 0.
//     - Deduplicates species across colony pop_groups in exact first-encounter
//       order (collapsing ~25 redundant owner lookups, CRules::CanSpeciesSpawn
//       0x0062ab90 trigger evaluations, and GetBestDefenseArmyType 0x00ef7f70
//       45-type scans + CScriptContext heap churn down to 1-2 unique species).
//     - Executes exact proportional quota allocation + flat stack garrison
//       matching with zero heap allocations, skipping orig_0x00a55c10 ONLY when
//       zero armies would be spawned, killed (TBK), or mutated (and zero
//       GlobalRNG 0x01c3e010 draws or fallback IDs would be consumed), while
//       delegating 100% of mutating/spawning colonies to orig_0x00a55c10.
//
//   S7M4a (0x0050dea0 — CNamelist::GenerateSequentialArmyName):
//     - Eliminates per-spawn deep-copy of CNamelist::m_ArmyNames (+0x178),
//       eliminates O(N_armies) heap serialization + Murmur3 hashing of all
//       8,000+ empire armies, and collapses the O(Ordinal * N_armies) 1..999
//       linear candidate format+hash scan (~46,000 heap allocs & ~4M loop ops
//       per spawned army) into a single zero-alloc 1,024-bit stack bitset
//       (uint64_t[16]) + _BitScanForward64 lowest-unused-ordinal lookup.
//     - Preserves 100% exact collision semantics for player-renamed literal
//       armies (is_literal != 0) and delegates >999 / empty-format random-name
//       fallbacks to orig_0x0050dea0 so GlobalRNG order is 100% untouched.
//
//   S7M4b (0x003ebe80 — CPersistentName::GetSerializedString):
//     - Replaces multi-pass recursive CPdxString concatenation (5 heap allocs
//       + 12 temporary CPdxString objects per "%SEQ%" army name across 57 call
//       sites including 0x0050d9f0) with a single-pass stack/TLS scratch
//       formatter + one final CPdxString::assign (0x001742f0) call.
//
// Environment toggles:
//   MTS_OPT_S7_MONTHLY=1          (Stage 7A master switch, default 1)
//   MTS_OPT_S7M_ARMY=1            (Slice 2 switch, default 1)
//   MTS_OPT_S7M_ARMY_QUOTA=1      (S7M3 0x00a55c10, default 1)
//   MTS_OPT_S7M_ARMY_ORDINAL=1    (S7M4a 0x0050dea0 + S7M4b 0x003ebe80, default 1)
//   MTS_S7_MONTHLY_VERIFY=1       (Live shadow-verifier against vanilla, default 0)
// ============================================================================

namespace army_rva {

// Hooked .pdata-ENTRY function prologues (subset of Slice 2 exclusive RVA set)
inline constexpr uint32_t kColonyUpdateDefenseArmies = 0x00a55c10u; // S7M3
inline constexpr uint32_t kNamelistGenSeqArmyName    = 0x0050dea0u; // S7M4a
inline constexpr uint32_t kPersistentNameGetString   = 0x003ebe80u; // S7M4b

// Audited read-only Stellaris v4.6.2 helpers (called directly, NEVER hooked)
inline constexpr uint32_t kFnGetMaxDefenseArmies     = 0x00ef7ee0u;
inline constexpr uint32_t kFnGetBestDefArmyForPop    = 0x00ef7f70u;
inline constexpr uint32_t kFnResolveScopeOwnerObj    = 0x00deb860u;
inline constexpr uint32_t kFnCanSpeciesSpawnDef      = 0x0062ab90u;
inline constexpr uint32_t kFnArmyTypePotCountry      = 0x00469fc0u;
inline constexpr uint32_t kFnArmyTypePotColonySp     = 0x0046a190u;
inline constexpr uint32_t kFnSeqFormatBuildPname     = 0x00505820u;
inline constexpr uint32_t kFnPdxStringAssign         = 0x001742f0u;
inline constexpr uint32_t kFnPdxStringClear          = 0x00174470u;
inline constexpr uint32_t kFnPnameMoveConstruct      = 0x003e8af0u;
inline constexpr uint32_t kFnPnameDestruct           = 0x002d4370u;
inline constexpr uint32_t kFnPnameEquals             = 0x003e92a0u;
inline constexpr uint32_t kFnPdxMurmur3Seed32        = 0x01d06850u;

// Audited Stellaris v4.6.2 global pointers & counters
inline constexpr uint32_t kGblPopGroupPool           = 0x0335a1d0u;
inline constexpr uint32_t kGblNullPopGroup           = 0x03358888u;
inline constexpr uint32_t kGblSpeciesPool            = 0x0335a1e0u;
inline constexpr uint32_t kGblNullSpecies            = 0x033580a8u;
inline constexpr uint32_t kGblCountryPool            = 0x0335a1e8u;
inline constexpr uint32_t kGblNullCountry            = 0x03358118u;
inline constexpr uint32_t kGblArmyPool               = 0x0335a1d8u;
inline constexpr uint32_t kGblNullArmy               = 0x03358ba0u;
inline constexpr uint32_t kGblRules                  = 0x03357a00u;
inline constexpr uint32_t kGblArmyTypeDB             = 0x03357778u;
inline constexpr uint32_t kGblNullArmyType           = 0x03358b90u;
inline constexpr uint32_t kGblGameState              = 0x03359b98u;
inline constexpr uint32_t kGblPerfActive1            = 0x0339b42bu;
inline constexpr uint32_t kGblGlobalRngCount         = 0x033660d8u;

} // namespace army_rva

// ============================================================================
// Exact Engine Data Layouts (verified against 0x003ebe80 / 0x003e83d0 / 0x0050dea0)
// ============================================================================

struct S7mPdxString {
    uint32_t alloc_tag    = 0;       // +0x00 (0 = standard heap, 1 = custom pool)
    uint32_t pad0         = 0;       // +0x04
    void*    custom_alloc = nullptr; // +0x08
    union {
        char  sso_buf[16];           // +0x10 (when cap < 16)
        char* heap_ptr;              // +0x10 (when cap >= 16)
    };
    uint64_t size         = 0;       // +0x20
    uint64_t cap          = 0x0fu;   // +0x28

    const char* c_str() const noexcept {
        return (cap >= 0x10u) ? heap_ptr : sso_buf;
    }
};
static_assert(sizeof(S7mPdxString) == 0x30, "S7mPdxString must be 0x30 bytes");
static_assert(offsetof(S7mPdxString, sso_buf) == 0x10, "sso_buf offset");
static_assert(offsetof(S7mPdxString, size) == 0x20, "size offset");
static_assert(offsetof(S7mPdxString, cap) == 0x28, "cap offset");

struct S7mPersistentName;

struct S7mPersistentNameParam {
    void*              vtable    = nullptr; // +0x00
    S7mPdxString       param_key = {};      // +0x08 .. +0x37
    S7mPersistentName* param_val = nullptr; // +0x38
};
static_assert(sizeof(S7mPersistentNameParam) == 0x40, "S7mPersistentNameParam must be 0x40 bytes");
static_assert(offsetof(S7mPersistentNameParam, param_key) == 0x08, "param_key offset");
static_assert(offsetof(S7mPersistentNameParam, param_val) == 0x38, "param_val offset");

struct S7mPersistentName {
    void*                   vtable       = nullptr; // +0x00
    S7mPdxString            key          = {};      // +0x08 .. +0x37
    uint8_t                 is_literal   = 0;       // +0x38
    uint8_t                 pad39[7]     = {};      // +0x39 .. +0x3f
    void*                   array_vtable = nullptr; // +0x40
    S7mPersistentNameParam* params_data  = nullptr; // +0x48
    int32_t                 params_cap   = 0;       // +0x50
    int32_t                 params_size  = 0;       // +0x54
};
static_assert(sizeof(S7mPersistentName) == 0x58, "S7mPersistentName must be 0x58 bytes");
static_assert(offsetof(S7mPersistentName, key) == 0x08, "key offset");
static_assert(offsetof(S7mPersistentName, is_literal) == 0x38, "is_literal offset");
static_assert(offsetof(S7mPersistentName, params_data) == 0x48, "params_data offset");
static_assert(offsetof(S7mPersistentName, params_size) == 0x54, "params_size offset");

// ============================================================================
// Verification Table & Pure Testable Algorithmic Kernels
// ============================================================================

struct S7mArmyVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_s7m_army_verify_table(const S7mArmyVerifyEntry** out_entries) noexcept;

// Exact CFixedPoint (x100000) overflow-safe signed multiply matching 0x00ef83b2..0x00ef8450.
int64_t s7m_fixed_mul_exact(int64_t a, int64_t b) noexcept;

// S7M3 proportional defense-army quota selection & steady-state garrison matcher.
struct S7mArmyWeightBucket {
    int32_t     weight;
    const void* army_type;
    uint32_t    species_id;
};

struct S7mExistingArmySlot {
    const void* army_type;
    uint32_t    species_id;
};

// Runs exact Vanilla Step C (0x00a55e36..0x00a55ec8): selects up to `quota` slots
// from `buckets[0..num_buckets-1]` (mutating bucket weights in-place just like Vanilla)
// and writes chosen positive-weight slots into `out_slots`. Returns number of slots written.
size_t s7m3_select_quota_slots(
    S7mArmyWeightBucket* buckets,
    size_t               num_buckets,
    int32_t              total_weight,
    int32_t              quota,
    S7mArmyWeightBucket* out_slots) noexcept;

// Runs exact Vanilla Step D + E steady-state equivalence test (0x00a55eca..0x00a56084):
// Returns true iff 0 existing defense armies fail to match (0 TBK kills) AND
// (!can_spawn || 0 selected quota slots remain unmatched, 0 spawns).
// Note: mutates `selected_slots[k].weight` to 0 as matches are consumed.
bool s7m3_is_garrison_steady_state(
    S7mArmyWeightBucket*       selected_slots,
    size_t                     num_selected,
    const S7mExistingArmySlot* existing_armies,
    size_t                     num_existing,
    bool                       can_spawn) noexcept;

// S7M4b single-pass recursive CPersistentName serializer matching 0x003ebe80 + 0x003e83d0.
bool s7m4_serialize_persistent_name(
    const S7mPersistentName* pname,
    std::vector<char>&       out_buf,
    int                      max_depth = 32);

// Exact Paradox streaming CMurmur3 x86_32 hash matching 0x01d06850 / 0x01d066b0.
uint32_t s7m4_pdx_murmur3_32(uint32_t seed, const char* data, uint32_t len) noexcept;

// Parses canonical non-zero decimal ordinal string "1".."999" -> [1, 999], or 0 if not in 1..999.
int32_t s7m4_parse_ordinal_1_to_999(const char* s, size_t len) noexcept;

// Finds lowest unused ordinal in [1, 999] from a 1,024-bit occupancy bitset via _BitScanForward64.
// Returns 0 if all ordinals 1..999 are occupied.
int32_t s7m4_find_lowest_unused_ordinal_bits(const uint64_t used_bits[16]) noexcept;

// Scans `army_names[0..army_count-1]` for "%SEQ%" names matching `fmt_cstr[0..fmt_len-1]`,
// builds the 1,024-bit occupancy bitset, checks literal-name Murmur3 collisions, and returns
// the exact lowest unused ordinal in [1, 999] (or 0 if all 1..999 are used or fallback needed).
int32_t s7m4_scan_owned_armies_for_ordinal(
    const S7mPersistentName* const* army_names,
    size_t                          army_count,
    const char*                     fmt_cstr,
    size_t                          fmt_len);

// ============================================================================
// Stage 7A Slice 2 Module Lifecycle & Telemetry Entry Points
// ============================================================================

OptModuleResult init_s7m_army(const MtContext& ctx);
void            shutdown_s7m_army(bool process_terminating);
void            append_s7m_army_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::s7m
