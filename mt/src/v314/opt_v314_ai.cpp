#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_v314_ai.h"

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <limits>
#include <memory>
#include <new>
#include <thread>
#include <vector>

namespace mts::v314 {

// ============================================================================
// Verified 12-Byte Prologues & Code Patches (Stellaris v3.14.1592653 / b9c5)
// ============================================================================
namespace {

constexpr uint8_t kSigGetBypassDistWeighted[12]    = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigGetBypassDistHops[12]        = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigGetBypassDistNoRelayHops[12] = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigGetBypassDistAlwaysBp[12]    = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigComputeNearestBypass[12]     = {0x4c,0x89,0x44,0x24,0x18,0x48,0x89,0x54,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigAiParallelDispatchTptN[12]   = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x20,0x89,0x54};
constexpr uint8_t kSigAiParallelDispatchTpt1[12]   = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigDiploParallelChunk[12]       = {0x4c,0x8b,0xdc,0x49,0x89,0x4b,0x08,0x41,0x54,0x41,0x55,0x48};

constexpr uint8_t kSigAiFindSafePath[12]           = {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigBypassCanCountryUse[12]      = {0x44,0x89,0x44,0x24,0x18,0x48,0x89,0x54,0x24,0x10,0x55,0x53};
constexpr uint8_t kSigFleetFindPathStd[12]         = {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigFleetFindPathAlt[12]         = {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89};

// S4A5c: 4 verified zero-delta LOCK ADD skip patches in CEconomicUnit::SumCountry
// (0x01309870 serial/main + 0x0132c700 parallel). All <= 29B for verify_all.py 32B check.
constexpr uint8_t kSigSumCountryLoopA[28] = {
    0x45,0x8b,0xc2, 0x49,0x8b,0x55,0x08, 0x48,0x8b,0x45,0xcf,
    0x48,0x8b,0x48,0x08, 0x4a,0x8b,0x04,0xc9, 0xf0,0x4a,0x0f,0xc1,0x04,0xc2,
    0x41,0xff,0xc2
};
constexpr uint8_t kPatchSumCountryLoopA[28] = {
    0x48,0x8b,0x45,0xcf, 0x48,0x8b,0x48,0x08, 0x4a,0x8b,0x04,0xc9,
    0x48,0x85,0xc0, 0x74,0x0b, 0x49,0x8b,0x55,0x08,
    0xf0,0x4a,0x01,0x04,0xca, 0x66,0x90
};

constexpr uint8_t kSigSumCountryLoopB[29] = {
    0x45,0x8b,0xc2, 0x49,0x8b,0x54,0x3b,0x08, 0x49,0x8b,0x04,0x1e,
    0x48,0x8b,0x48,0x08, 0x4a,0x8b,0x04,0xc9, 0xf0,0x4a,0x0f,0xc1,0x04,0xc2,
    0x41,0xff,0xc2
};
constexpr uint8_t kPatchSumCountryLoopB[29] = {
    0x49,0x8b,0x04,0x1e, 0x48,0x8b,0x48,0x08, 0x4a,0x8b,0x04,0xc9,
    0x48,0x85,0xc0, 0x74,0x0c, 0x49,0x8b,0x54,0x3b,0x08,
    0xf0,0x4a,0x01,0x04,0xca, 0x66,0x90
};

constexpr uint8_t kSigSumCountryParLoopA[28] = {
    0x41,0x8b,0xc8, 0x49,0x8b,0x42,0x08, 0x48,0x8d,0x14,0xc8,
    0x48,0x8b,0x45,0x00, 0x48,0x8b,0x48,0x08, 0x4a,0x8b,0x04,0xc9,
    0xf0,0x48,0x0f,0xc1,0x02
};
constexpr uint8_t kPatchSumCountryParLoopA[28] = {
    0x48,0x8b,0x45,0x00, 0x48,0x8b,0x48,0x08, 0x4a,0x8b,0x04,0xc9,
    0x48,0x85,0xc0, 0x74,0x0b, 0x49,0x8b,0x52,0x08,
    0xf0,0x4a,0x01,0x04,0xc2, 0x66,0x90
};

constexpr uint8_t kSigSumCountryParLoopB[28] = {
    0x41,0x8b,0xc8, 0x48,0x8b,0x43,0x08, 0x48,0x8d,0x14,0xc8,
    0x48,0x8b,0x45,0x00, 0x48,0x8b,0x48,0x08, 0x4a,0x8b,0x04,0xc9,
    0xf0,0x48,0x0f,0xc1,0x02
};
constexpr uint8_t kPatchSumCountryParLoopB[28] = {
    0x48,0x8b,0x45,0x00, 0x48,0x8b,0x48,0x08, 0x4a,0x8b,0x04,0xc9,
    0x48,0x85,0xc0, 0x74,0x0b, 0x48,0x8b,0x53,0x08,
    0xf0,0x4a,0x01,0x04,0xc2, 0x66,0x90
};

constexpr uint8_t kSigTriggerEvaluate[12]          = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x20,0x56,0x57};
constexpr uint8_t kSigAndTriggerEvalImpl[12]       = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigOrTriggerEvalImpl[12]        = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigNorTriggerEvalImpl[12]       = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigNandTriggerEvalImpl[12]      = {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89};

enum VerifyIdx : size_t {
    kVIdx_DistWeighted   = 0,
    kVIdx_DistHops       = 1,
    kVIdx_DistNoRelay    = 2,
    kVIdx_DistAlwaysBp   = 3,
    kVIdx_NearestBypass  = 4,
    kVIdx_AiDispatchTptN = 5,
    kVIdx_AiDispatchTpt1 = 6,
    kVIdx_DiploChunk     = 7,
    kVIdx_AiFindSafePath = 8,
    kVIdx_BypassCanUse   = 9,
    kVIdx_FleetPathStd   = 10,
    kVIdx_FleetPathAlt   = 11,
    kVIdx_SumLoopA       = 12,
    kVIdx_SumLoopB       = 13,
    kVIdx_SumParLoopA    = 14,
    kVIdx_SumParLoopB    = 15,
    kVIdx_TrigEval       = 16,
    kVIdx_TrigAnd        = 17,
    kVIdx_TrigOr         = 18,
    kVIdx_TrigNor        = 19,
    kVIdx_TrigNand       = 20,
};

constexpr AiHookVerifyEntry kAiVerifyTable[] = {
    { "GetBypassDistWeighted",    ai_rva::kGetBypassDistWeighted,    kSigGetBypassDistWeighted,    sizeof(kSigGetBypassDistWeighted),    false },
    { "GetBypassDistHops",        ai_rva::kGetBypassDistHops,        kSigGetBypassDistHops,        sizeof(kSigGetBypassDistHops),        false },
    { "GetBypassDistNoRelayHops", ai_rva::kGetBypassDistNoRelayHops, kSigGetBypassDistNoRelayHops, sizeof(kSigGetBypassDistNoRelayHops), false },
    { "GetBypassDistAlwaysBp",    ai_rva::kGetBypassDistAlwaysBp,    kSigGetBypassDistAlwaysBp,    sizeof(kSigGetBypassDistAlwaysBp),    false },
    { "ComputeNearestBypass",     ai_rva::kComputeNearestBypass,     kSigComputeNearestBypass,     sizeof(kSigComputeNearestBypass),     false },
    { "AiParallelDispatchTptN",   ai_rva::kAiParallelDispatchTptN,   kSigAiParallelDispatchTptN,   sizeof(kSigAiParallelDispatchTptN),   false },
    { "AiParallelDispatchTpt1",   ai_rva::kAiParallelDispatchTpt1,   kSigAiParallelDispatchTpt1,   sizeof(kSigAiParallelDispatchTpt1),   false },
    { "DiploParallelChunk",       ai_rva::kDiploParallelChunk,       kSigDiploParallelChunk,       sizeof(kSigDiploParallelChunk),       false },
    { "S4A2a_AiFindSafePath",     ai_rva::kAiFindSafePath,           kSigAiFindSafePath,           sizeof(kSigAiFindSafePath),           false },
    { "S4A2b_BypassCanCountryUse",ai_rva::kBypassCanCountryUse,      kSigBypassCanCountryUse,      sizeof(kSigBypassCanCountryUse),      false },
    { "S4A3a_FleetFindPathStd",   ai_rva::kFleetFindPathStd,         kSigFleetFindPathStd,         sizeof(kSigFleetFindPathStd),         false },
    { "S4A3b_FleetFindPathAlt",   ai_rva::kFleetFindPathAlt,         kSigFleetFindPathAlt,         sizeof(kSigFleetFindPathAlt),         false },
    { "S4A5c_SumCountryLoopA",    ai_rva::kSumCountryLoopAPatch,     kSigSumCountryLoopA,          sizeof(kSigSumCountryLoopA),          true  },
    { "S4A5c_SumCountryLoopB",    ai_rva::kSumCountryLoopBPatch,     kSigSumCountryLoopB,          sizeof(kSigSumCountryLoopB),          true  },
    { "S4A5c_SumCountryParLoopA", ai_rva::kSumCountryParLoopAPatch,  kSigSumCountryParLoopA,       sizeof(kSigSumCountryParLoopA),       true  },
    { "S4A5c_SumCountryParLoopB", ai_rva::kSumCountryParLoopBPatch,  kSigSumCountryParLoopB,       sizeof(kSigSumCountryParLoopB),       true  },
    { "S4A6a_TriggerEvaluate",    ai_rva::kTriggerEvaluate,          kSigTriggerEvaluate,          sizeof(kSigTriggerEvaluate),          false },
    { "S4A6b_AndTriggerEvalImpl", ai_rva::kAndTriggerEvalImpl,       kSigAndTriggerEvalImpl,       sizeof(kSigAndTriggerEvalImpl),       false },
    { "S4A6c_OrTriggerEvalImpl",  ai_rva::kOrTriggerEvalImpl,        kSigOrTriggerEvalImpl,        sizeof(kSigOrTriggerEvalImpl),        false },
    { "S4A6d_NorTriggerEvalImpl", ai_rva::kNorTriggerEvalImpl,       kSigNorTriggerEvalImpl,       sizeof(kSigNorTriggerEvalImpl),       false },
    { "S4A6e_NandTriggerEvalImpl",ai_rva::kNandTriggerEvalImpl,      kSigNandTriggerEvalImpl,      sizeof(kSigNandTriggerEvalImpl),      false },
};

constexpr SumCountryPatchSpec kSumCountryPatchSpecs[] = {
    { "S4A5c_SumCountryLoopA",    ai_rva::kSumCountryLoopAPatch,    kSigSumCountryLoopA,    kPatchSumCountryLoopA,    sizeof(kPatchSumCountryLoopA) },
    { "S4A5c_SumCountryLoopB",    ai_rva::kSumCountryLoopBPatch,    kSigSumCountryLoopB,    kPatchSumCountryLoopB,    sizeof(kPatchSumCountryLoopB) },
    { "S4A5c_SumCountryParLoopA", ai_rva::kSumCountryParLoopAPatch, kSigSumCountryParLoopA, kPatchSumCountryParLoopA, sizeof(kPatchSumCountryParLoopA) },
    { "S4A5c_SumCountryParLoopB", ai_rva::kSumCountryParLoopBPatch, kSigSumCountryParLoopB, kPatchSumCountryParLoopB, sizeof(kPatchSumCountryParLoopB) },
};

constexpr size_t   kTebTlsSlotsOffset = 0x1480u;
constexpr uint32_t kMaxAiThreads      = 256u;
constexpr uint32_t kMaxCountrySlots   = 2048u;
constexpr int32_t  kMaxLptCountries   = 4096;
constexpr int32_t  kMaxPathNodes      = 16384;
constexpr uint32_t kBypassCacheCap    = 8192u;
constexpr uint32_t kTrigTableSize     = 4096u;
constexpr uint32_t kTrigTableMask     = kTrigTableSize - 1u;
constexpr int32_t  kMaxTrigStackDepth = 64;

enum : uint8_t {
    kTrigKindEmpty    = 0u,
    kTrigKindAnd      = 1u,
    kTrigKindOr       = 2u,
    kTrigKindNor      = 3u,
    kTrigKindNand     = 4u,
    kTrigKindScripted = 5u,
    kTrigKindLeaf     = 6u,
};

bool probe_fast_teb_tls(DWORD idx) noexcept {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) return false;
    const DWORD saved_err = GetLastError();
    constexpr uintptr_t kSentinel = 0x5A5A13572468A5A5ULL;
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        SetLastError(saved_err);
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    SetLastError(saved_err);
    return check == kSentinel;
}

inline uint64_t fnv1a_mix_u64(uint64_t h, uint64_t v) noexcept {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

inline bool lex_less(int64_t d1, uint32_t h1, int64_t d2, uint32_t h2) noexcept {
    return (d1 < d2) || (d1 == d2 && h1 < h2);
}

inline double qpc_elapsed_ms(int64_t t0, int64_t t1, int64_t freq) noexcept {
    if (freq <= 0 || t1 <= t0) return 0.0;
    return static_cast<double>(t1 - t0) * 1000.0 / static_cast<double>(freq);
}

inline int64_t read_qpc_i64() noexcept {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

std::atomic<uint64_t> g_next_snap_uid{ 1u };
std::atomic<uint64_t> g_next_graph_uid{ 1u };

// ============================================================================
// 4-ary Min-Heap & Generation-Stamped L2 Scratch for Bidirectional & Resumable
// ============================================================================

struct AiHeapEntry {
    int64_t  dist;
    uint32_t node;
    uint16_t hops;
    uint16_t pad;
};
static_assert(sizeof(AiHeapEntry) == 16, "AiHeapEntry must be 16 bytes");

inline bool heap_entry_less(const AiHeapEntry& a, const AiHeapEntry& b) noexcept {
    return (a.dist < b.dist) || (a.dist == b.dist && a.hops < b.hops);
}

inline void heap4_push(std::vector<AiHeapEntry>& h, const AiHeapEntry& val) {
    size_t pos = h.size();
    h.push_back(val);
    AiHeapEntry* const d = h.data();
    while (pos > 0u) {
        const size_t par = (pos - 1u) >> 2u;
        if (!heap_entry_less(val, d[par])) {
            break;
        }
        d[pos] = d[par];
        pos = par;
    }
    d[pos] = val;
}

inline AiHeapEntry heap4_pop(std::vector<AiHeapEntry>& h) noexcept {
    AiHeapEntry* const d = h.data();
    const AiHeapEntry top  = d[0];
    const AiHeapEntry last = h.back();
    h.pop_back();
    const size_t sz = h.size();
    if (sz > 0u) {
        size_t pos = 0u;
        for (;;) {
            const size_t c0 = (pos << 2u) + 1u;
            if (c0 >= sz) {
                break;
            }
            size_t best = c0;
            const size_t c_end = (c0 + 4u <= sz) ? (c0 + 4u) : sz;
            for (size_t c = c0 + 1u; c < c_end; ++c) {
                if (heap_entry_less(d[c], d[best])) {
                    best = c;
                }
            }
            if (!heap_entry_less(d[best], last)) {
                break;
            }
            d[pos] = d[best];
            pos = best;
        }
        d[pos] = last;
    }
    return top;
}

struct AiBidirScratch {
    uint32_t                 cur_gen = 0u;
    std::vector<uint32_t>    gen_f;
    std::vector<uint32_t>    gen_b;
    std::vector<int64_t>     dist_f;
    std::vector<int64_t>     dist_b;
    std::vector<uint16_t>    hops_f;
    std::vector<uint16_t>    hops_b;
    std::vector<AiHeapEntry> pq_f;
    std::vector<AiHeapEntry> pq_b;
    std::vector<uint32_t>    bfs_qf;
    std::vector<uint32_t>    bfs_qb;

    void ensure_capacity(int32_t n) {
        const size_t nu = static_cast<size_t>(n);
        if (gen_f.size() < nu) {
            gen_f.resize(nu, 0u);
            gen_b.resize(nu, 0u);
            dist_f.resize(nu, ai_rva::kInfDist);
            dist_b.resize(nu, ai_rva::kInfDist);
            hops_f.resize(nu, ai_rva::kUnreachableHops);
            hops_b.resize(nu, ai_rva::kUnreachableHops);
            bfs_qf.resize(nu);
            bfs_qb.resize(nu);
            if (pq_f.capacity() < 256u) {
                pq_f.reserve(256u);
                pq_b.reserve(256u);
            }
        }
    }

    uint32_t next_gen() {
        ++cur_gen;
        if (cur_gen == 0u) {
            std::fill(gen_f.begin(), gen_f.end(), 0u);
            std::fill(gen_b.begin(), gen_b.end(), 0u);
            cur_gen = 1u;
        }
        return cur_gen;
    }
};

struct AiResumableSlotData {
    uint32_t                 cur_gen   = 0u;
    bool                     exhausted = false;
    uint32_t                 bfs_head  = 0u;
    std::vector<uint32_t>    node_gen;
    std::vector<uint8_t>     state; // 1 = open, 2 = settled
    std::vector<int64_t>     dist;
    std::vector<uint16_t>    hops;
    std::vector<AiHeapEntry> heap;
    std::vector<uint32_t>    bfs_q;

    uint32_t reset_for(int32_t n, uint8_t mode) {
        const size_t nu = static_cast<size_t>(n);
        if (node_gen.size() < nu) {
            node_gen.resize(nu, 0u);
            state.resize(nu, 0u);
            hops.resize(nu, ai_rva::kUnreachableHops);
        }
        if (mode == 0u && dist.size() < nu) {
            dist.resize(nu, ai_rva::kInfDist);
        }
        ++cur_gen;
        if (cur_gen == 0u) {
            std::fill(node_gen.begin(), node_gen.end(), 0u);
            cur_gen = 1u;
        }
        exhausted = false;
        bfs_head  = 0u;
        heap.clear();
        bfs_q.clear();
        return cur_gen;
    }
};

} // namespace

struct AiQueryScratch {
    AiBidirScratch      bidir;
    AiResumableSlotData slots[AiThreadCache::kResumableSlots];
};

AiThreadCache::~AiThreadCache() noexcept {
    delete scratch;
    scratch = nullptr;
}

void release_ai_thread_cache_scratch(AiThreadCache* tc) noexcept {
    if (tc && tc->scratch) {
        delete tc->scratch;
        tc->scratch = nullptr;
    }
}

namespace {

inline AiQueryScratch* ensure_query_scratch(AiThreadCache* tc) {
    if (!tc) {
        return nullptr;
    }
    if (!tc->scratch) {
        tc->scratch = new AiQueryScratch();
    }
    return tc->scratch;
}

inline size_t recent_tag_set_idx(uint64_t snap_uid, int32_t anchor, uint8_t mode) noexcept {
    const uint32_t h = (static_cast<uint32_t>(anchor) * 2654435761u) ^
                       (static_cast<uint32_t>(mode) * 2246822519u) ^
                       (static_cast<uint32_t>(snap_uid) * 3266489917u);
    return static_cast<size_t>((h >> 24u) ^ h) & (AiThreadCache::kTagSets - 1u);
}

constexpr uint64_t kRecentPromoteWindow = 32ULL;

inline bool lookup_recent_tag(
    const AiRecentAnchorTag (&table)[AiThreadCache::kTagSets][AiThreadCache::kTagWays],
    uint64_t snap_uid,
    uint64_t tls_gen,
    uint64_t cur_qseq,
    int32_t  anchor,
    uint8_t  mode,
    uint8_t  dir) noexcept
{
    const size_t set_i = recent_tag_set_idx(snap_uid, anchor, mode);
    const AiRecentAnchorTag* ways = table[set_i];
    for (size_t w = 0u; w < AiThreadCache::kTagWays; ++w) {
        if (ways[w].anchor == anchor &&
            ways[w].snap_uid == snap_uid &&
            ways[w].tls_gen == tls_gen &&
            ways[w].mode == mode &&
            ways[w].dir == dir &&
            (cur_qseq - ways[w].last_seq) <= kRecentPromoteWindow) {
            return true;
        }
    }
    return false;
}

inline void insert_recent_tag(
    AiRecentAnchorTag (&table)[AiThreadCache::kTagSets][AiThreadCache::kTagWays],
    uint8_t           (&hands)[AiThreadCache::kTagSets],
    uint64_t          snap_uid,
    uint64_t          tls_gen,
    uint64_t          cur_qseq,
    int32_t           anchor,
    uint8_t           mode,
    uint8_t           dir) noexcept
{
    const size_t set_i = recent_tag_set_idx(snap_uid, anchor, mode);
    AiRecentAnchorTag* ways = table[set_i];
    for (size_t w = 0u; w < AiThreadCache::kTagWays; ++w) {
        if (ways[w].anchor == anchor &&
            ways[w].snap_uid == snap_uid &&
            ways[w].tls_gen == tls_gen &&
            ways[w].mode == mode &&
            ways[w].dir == dir) {
            ways[w].last_seq = cur_qseq;
            return;
        }
    }
    const size_t way_i = static_cast<size_t>(hands[set_i]++) & (AiThreadCache::kTagWays - 1u);
    ways[way_i] = { snap_uid, tls_gen, cur_qseq, anchor, mode, dir, 0u };
}

inline size_t pick_resumable_evict_slot(const AiThreadCache* tc, uint64_t tls_gen) noexcept {
    size_t   best_s    = 0u;
    uint64_t best_tick = UINT64_MAX;
    for (size_t s = 0u; s < AiThreadCache::kResumableSlots; ++s) {
        const AiResumableSlotMeta& m = tc->slots[s];
        if (!m.snap || m.tls_gen != tls_gen) {
            return s;
        }
        if (m.lru_tick < best_tick) {
            best_tick = m.lru_tick;
            best_s    = s;
        }
    }
    return best_s;
}

// Bidirectional 4-ary Heap Dijkstra with exact lexicographic (dist, hops) tie-breaking.
AiDistResult run_bidir_weighted(
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiBidirScratch&              sc)
{
    const int32_t n = snap.num_nodes;
    sc.ensure_capacity(n);
    const uint32_t gen = sc.next_gen();

    uint32_t* const gen_f  = sc.gen_f.data();
    uint32_t* const gen_b  = sc.gen_b.data();
    int64_t*  const dist_f = sc.dist_f.data();
    int64_t*  const dist_b = sc.dist_b.data();
    uint16_t* const hops_f = sc.hops_f.data();
    uint16_t* const hops_b = sc.hops_b.data();

    auto& pq_f = sc.pq_f;
    auto& pq_b = sc.pq_b;
    pq_f.clear();
    pq_b.clear();

    const uint32_t s_u = static_cast<uint32_t>(src_sys);
    const uint32_t t_u = static_cast<uint32_t>(dst_sys);

    gen_f[s_u]  = gen;
    dist_f[s_u] = 0LL;
    hops_f[s_u] = 0u;
    pq_f.push_back({ 0LL, s_u, 0u, 0u });

    gen_b[t_u]  = gen;
    dist_b[t_u] = 0LL;
    hops_b[t_u] = 0u;
    pq_b.push_back({ 0LL, t_u, 0u, 0u });

    int64_t  best_d = ai_rva::kInfDist;
    uint32_t best_h = ai_rva::kUnreachableHops;

    const uint32_t* const f_rp = snap.fwd_row_ptr.data();
    const uint32_t* const f_to = snap.fwd_to.data();
    const int64_t*  const f_co = snap.fwd_cost.data();

    const uint32_t* const r_rp = snap.rev_row_ptr.data();
    const uint32_t* const r_fr = snap.rev_from.data();
    const int64_t*  const r_co = snap.rev_cost.data();

    for (;;) {
        while (!pq_f.empty()) {
            const AiHeapEntry& tf = pq_f[0];
            if (tf.dist == dist_f[tf.node] && tf.hops == hops_f[tf.node]) {
                break;
            }
            heap4_pop(pq_f);
        }
        while (!pq_b.empty()) {
            const AiHeapEntry& tb = pq_b[0];
            if (tb.dist == dist_b[tb.node] && tb.hops == hops_b[tb.node]) {
                break;
            }
            heap4_pop(pq_b);
        }

        if (pq_f.empty() || pq_b.empty()) {
            break;
        }

        // Strict `>` guarantees every equal-distance path with fewer hops is explored!
        if (best_d < ai_rva::kInfDist && (pq_f[0].dist + pq_b[0].dist > best_d)) {
            break;
        }

        const bool expand_fwd = (pq_f[0].dist < pq_b[0].dist) ||
                                (pq_f[0].dist == pq_b[0].dist && pq_f.size() <= pq_b.size());

        if (expand_fwd) {
            const AiHeapEntry cur = heap4_pop(pq_f);
            const uint32_t u  = cur.node;
            const uint32_t nh = static_cast<uint32_t>(cur.hops) + 1u;
            if (nh >= ai_rva::kUnreachableHops) {
                continue;
            }
            const uint16_t nh16 = static_cast<uint16_t>(nh);

            const uint32_t eb = f_rp[u];
            const uint32_t ee = f_rp[u + 1u];
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const uint32_t v  = f_to[ei];
                const int64_t  nd = cur.dist + f_co[ei];
                bool improved = false;
                if (gen_f[v] != gen) {
                    gen_f[v]  = gen;
                    dist_f[v] = nd;
                    hops_f[v] = nh16;
                    improved  = true;
                } else if (nd < dist_f[v] || (nd == dist_f[v] && nh16 < hops_f[v])) {
                    dist_f[v] = nd;
                    hops_f[v] = nh16;
                    improved  = true;
                }
                if (improved) {
                    if (gen_b[v] == gen) {
                        const int64_t  md = nd + dist_b[v];
                        const uint32_t mh = nh + static_cast<uint32_t>(hops_b[v]);
                        if (lex_less(md, mh, best_d, best_h)) {
                            best_d = md;
                            best_h = mh;
                        }
                    }
                    if (nd <= best_d) {
                        heap4_push(pq_f, { nd, v, nh16, 0u });
                    }
                }
            }
        } else {
            const AiHeapEntry cur = heap4_pop(pq_b);
            const uint32_t v  = cur.node;
            const uint32_t nh = static_cast<uint32_t>(cur.hops) + 1u;
            if (nh >= ai_rva::kUnreachableHops) {
                continue;
            }
            const uint16_t nh16 = static_cast<uint16_t>(nh);

            const uint32_t eb = r_rp[v];
            const uint32_t ee = r_rp[v + 1u];
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const uint32_t u  = r_fr[ei];
                const int64_t  nd = cur.dist + r_co[ei];
                bool improved = false;
                if (gen_b[u] != gen) {
                    gen_b[u]  = gen;
                    dist_b[u] = nd;
                    hops_b[u] = nh16;
                    improved  = true;
                } else if (nd < dist_b[u] || (nd == dist_b[u] && nh16 < hops_b[u])) {
                    dist_b[u] = nd;
                    hops_b[u] = nh16;
                    improved  = true;
                }
                if (improved) {
                    if (gen_f[u] == gen) {
                        const int64_t  md = dist_f[u] + nd;
                        const uint32_t mh = static_cast<uint32_t>(hops_f[u]) + nh;
                        if (lex_less(md, mh, best_d, best_h)) {
                            best_d = md;
                            best_h = mh;
                        }
                    }
                    if (nd <= best_d) {
                        heap4_push(pq_b, { nd, u, nh16, 0u });
                    }
                }
            }
        }
    }

    if (best_d >= ai_rva::kInfDist || best_h >= ai_rva::kUnreachableHops) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    return { best_d, static_cast<uint16_t>(best_h), 0u, 0u };
}

// Bidirectional Level-BFS on unweighted directed CSR (zero heap!).
AiDistResult run_bidir_hops(
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiBidirScratch&              sc)
{
    const int32_t n = snap.num_nodes;
    sc.ensure_capacity(n);
    const uint32_t gen = sc.next_gen();

    uint32_t* const gen_f  = sc.gen_f.data();
    uint32_t* const gen_b  = sc.gen_b.data();
    uint16_t* const hops_f = sc.hops_f.data();
    uint16_t* const hops_b = sc.hops_b.data();
    uint32_t* const q_f    = sc.bfs_qf.data();
    uint32_t* const q_b    = sc.bfs_qb.data();

    const uint32_t s_u = static_cast<uint32_t>(src_sys);
    const uint32_t t_u = static_cast<uint32_t>(dst_sys);

    gen_f[s_u]  = gen;
    hops_f[s_u] = 0u;
    size_t qh_f = 0u;
    size_t qt_f = 0u;
    q_f[qt_f++] = s_u;

    gen_b[t_u]  = gen;
    hops_b[t_u] = 0u;
    size_t qh_b = 0u;
    size_t qt_b = 0u;
    q_b[qt_b++] = t_u;

    uint32_t best_h = ai_rva::kUnreachableHops;

    const uint32_t* const f_rp = snap.fwd_row_ptr.data();
    const uint32_t* const f_to = snap.fwd_to.data();
    const uint32_t* const r_rp = snap.rev_row_ptr.data();
    const uint32_t* const r_fr = snap.rev_from.data();

    while (qh_f < qt_f && qh_b < qt_b) {
        const uint32_t lvl_f = hops_f[q_f[qh_f]];
        const uint32_t lvl_b = hops_b[q_b[qh_b]];
        if (lvl_f + lvl_b + 1u >= best_h) {
            break;
        }

        if ((qt_f - qh_f) <= (qt_b - qh_b)) {
            const size_t   lvl_end = qt_f;
            const uint32_t nh      = lvl_f + 1u;
            if (nh >= ai_rva::kUnreachableHops) {
                break;
            }
            const uint16_t nh16 = static_cast<uint16_t>(nh);
            while (qh_f < lvl_end) {
                const uint32_t u  = q_f[qh_f++];
                const uint32_t eb = f_rp[u];
                const uint32_t ee = f_rp[u + 1u];
                for (uint32_t ei = eb; ei < ee; ++ei) {
                    const uint32_t v = f_to[ei];
                    if (gen_f[v] != gen) {
                        gen_f[v]    = gen;
                        hops_f[v]   = nh16;
                        q_f[qt_f++] = v;
                        if (gen_b[v] == gen) {
                            const uint32_t cand = nh + static_cast<uint32_t>(hops_b[v]);
                            if (cand < best_h) {
                                best_h = cand;
                            }
                        }
                    }
                }
            }
        } else {
            const size_t   lvl_end = qt_b;
            const uint32_t nh      = lvl_b + 1u;
            if (nh >= ai_rva::kUnreachableHops) {
                break;
            }
            const uint16_t nh16 = static_cast<uint16_t>(nh);
            while (qh_b < lvl_end) {
                const uint32_t v  = q_b[qh_b++];
                const uint32_t eb = r_rp[v];
                const uint32_t ee = r_rp[v + 1u];
                for (uint32_t ei = eb; ei < ee; ++ei) {
                    const uint32_t u = r_fr[ei];
                    if (gen_b[u] != gen) {
                        gen_b[u]    = gen;
                        hops_b[u]   = nh16;
                        q_b[qt_b++] = u;
                        if (gen_f[u] == gen) {
                            const uint32_t cand = static_cast<uint32_t>(hops_f[u]) + nh;
                            if (cand < best_h) {
                                best_h = cand;
                            }
                        }
                    }
                }
            }
        }
    }

    if (best_h >= ai_rva::kUnreachableHops) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    return { static_cast<int64_t>(best_h) * ai_rva::kFixedOne, static_cast<uint16_t>(best_h), 0u, 0u };
}

void init_resumable_weighted_slot(
    AiResumableSlotMeta&         meta,
    AiResumableSlotData&         data,
    const CountryBypassSnapshot& snap,
    uint64_t                     tls_gen,
    uint64_t                     lru_tick,
    int32_t                      anchor,
    uint8_t                      dir)
{
    const uint32_t gen = data.reset_for(snap.num_nodes, 0u);
    const uint32_t a_u = static_cast<uint32_t>(anchor);
    data.node_gen[a_u] = gen;
    data.state[a_u]    = 1u;
    data.dist[a_u]     = 0LL;
    data.hops[a_u]     = 0u;
    data.heap.push_back({ 0LL, a_u, 0u, 0u });

    meta.snap     = &snap;
    meta.snap_uid = snap.snap_uid;
    meta.tls_gen  = tls_gen;
    meta.lru_tick = lru_tick;
    meta.anchor   = anchor;
    meta.mode     = 0u;
    meta.dir      = dir;
}

AiDistResult query_resumable_weighted_slot(
    const CountryBypassSnapshot& snap,
    AiResumableSlotData&         data,
    uint8_t                      dir,
    int32_t                      target)
{
    const uint32_t gen = data.cur_gen;
    const uint32_t t_u = static_cast<uint32_t>(target);

    uint32_t* const ngen  = data.node_gen.data();
    uint8_t*  const state = data.state.data();
    int64_t*  const dist  = data.dist.data();
    uint16_t* const hops  = data.hops.data();

    if (ngen[t_u] == gen && state[t_u] == 2u) {
        return { dist[t_u], hops[t_u], 0u, 0u };
    }
    if (data.exhausted) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }

    const uint32_t* const rp = (dir == 0u) ? snap.fwd_row_ptr.data() : snap.rev_row_ptr.data();
    const uint32_t* const nb = (dir == 0u) ? snap.fwd_to.data()      : snap.rev_from.data();
    const int64_t*  const co = (dir == 0u) ? snap.fwd_cost.data()    : snap.rev_cost.data();
    auto&                 pq = data.heap;

    while (!pq.empty()) {
        const AiHeapEntry cur = heap4_pop(pq);
        const uint32_t u = cur.node;
        if (state[u] == 2u || cur.dist != dist[u] || cur.hops != hops[u]) {
            continue;
        }
        state[u] = 2u;

        // Always expand u's outgoing edges BEFORE pausing so heap state remains 100% valid on resume!
        const uint32_t nh = static_cast<uint32_t>(cur.hops) + 1u;
        if (nh < ai_rva::kUnreachableHops) {
            const uint16_t nh16 = static_cast<uint16_t>(nh);
            const uint32_t eb   = rp[u];
            const uint32_t ee   = rp[u + 1u];
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const uint32_t v  = nb[ei];
                const int64_t  nd = cur.dist + co[ei];
                if (ngen[v] != gen) {
                    ngen[v]  = gen;
                    state[v] = 1u;
                    dist[v]  = nd;
                    hops[v]  = nh16;
                    heap4_push(pq, { nd, v, nh16, 0u });
                } else if (state[v] != 2u && (nd < dist[v] || (nd == dist[v] && nh16 < hops[v]))) {
                    dist[v] = nd;
                    hops[v] = nh16;
                    heap4_push(pq, { nd, v, nh16, 0u });
                }
            }
        }

        if (u == t_u) {
            return { cur.dist, cur.hops, 0u, 0u };
        }
    }

    data.exhausted = true;
    return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
}

void init_resumable_hops_slot(
    AiResumableSlotMeta&         meta,
    AiResumableSlotData&         data,
    const CountryBypassSnapshot& snap,
    uint64_t                     tls_gen,
    uint64_t                     lru_tick,
    int32_t                      anchor,
    uint8_t                      dir)
{
    const uint32_t gen = data.reset_for(snap.num_nodes, 1u);
    const uint32_t a_u = static_cast<uint32_t>(anchor);
    data.node_gen[a_u] = gen;
    data.hops[a_u]     = 0u;
    data.bfs_q.push_back(a_u);

    meta.snap     = &snap;
    meta.snap_uid = snap.snap_uid;
    meta.tls_gen  = tls_gen;
    meta.lru_tick = lru_tick;
    meta.anchor   = anchor;
    meta.mode     = 1u;
    meta.dir      = dir;
}

AiDistResult query_resumable_hops_slot(
    const CountryBypassSnapshot& snap,
    AiResumableSlotData&         data,
    uint8_t                      dir,
    int32_t                      target)
{
    const uint32_t gen = data.cur_gen;
    const uint32_t t_u = static_cast<uint32_t>(target);

    uint32_t* const ngen = data.node_gen.data();
    uint16_t* const hops = data.hops.data();

    if (ngen[t_u] == gen) {
        const uint16_t h = hops[t_u];
        return { static_cast<int64_t>(h) * ai_rva::kFixedOne, h, 0u, 0u };
    }
    if (data.exhausted) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }

    const uint32_t* const rp = (dir == 0u) ? snap.fwd_row_ptr.data() : snap.rev_row_ptr.data();
    const uint32_t* const nb = (dir == 0u) ? snap.fwd_to.data()      : snap.rev_from.data();
    auto&                 q  = data.bfs_q;

    while (data.bfs_head < static_cast<uint32_t>(q.size())) {
        const uint32_t u  = q[data.bfs_head++];
        const uint32_t nh = static_cast<uint32_t>(hops[u]) + 1u;
        if (nh >= ai_rva::kUnreachableHops) {
            continue;
        }
        const uint16_t nh16 = static_cast<uint16_t>(nh);
        const uint32_t eb   = rp[u];
        const uint32_t ee   = rp[u + 1u];
        bool found_target   = false;

        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = nb[ei];
            if (ngen[v] != gen) {
                ngen[v] = gen;
                hops[v] = nh16;
                q.push_back(v);
                if (v == t_u) {
                    found_target = true;
                }
            }
        }
        if (found_target) {
            return { static_cast<int64_t>(nh16) * ai_rva::kFixedOne, nh16, 0u, 0u };
        }
    }

    data.exhausted = true;
    return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
}

} // namespace

// ============================================================================
// Pure, Unit-Testable Stage 3B Core Implementations
// ============================================================================

int64_t ai_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global) noexcept {
    // Exact match to v3.14 0x0058f880..0x0058f930:
    //   r9 = base_cost + 0x186a0;
    //   if (base_speed == 0 || (uint64_t(raw_weight) + 0x7ffffffffffffffeULL) > 0xfffffffffffffffcULL)
    //       return r9 + 0x00000000FFFFFFFFLL;
    //   return r9 + (raw_weight * 0x186a0LL) / base_speed;
    const int64_t base_c = base_cost_global + ai_rva::kFixedOne;
    if (base_speed_global == 0) {
        return base_c + 0x00000000FFFFFFFFLL;
    }
    const uint64_t shifted = static_cast<uint64_t>(raw_weight) + 0x7ffffffffffffffeULL;
    if (shifted > 0xfffffffffffffffcULL) {
        return base_c + 0x00000000FFFFFFFFLL;
    }
    return base_c + (raw_weight * ai_rva::kFixedOne) / base_speed_global;
}

bool build_galaxy_hyperlane_graph(
    const AiHyperlaneGraphInput& input,
    uint32_t                     requested_threads,
    GalaxyHyperlaneGraph*        out_graph)
{
    (void)requested_threads;
    if (!out_graph) {
        return false;
    }
    const int32_t n = input.num_nodes;
    if (n <= 0 || n > kAiMaxApspNodes) {
        return false;
    }
    if (input.row_ptr.size() != static_cast<size_t>(n) + 1u) {
        return false;
    }
    if (input.row_ptr[0] != 0u || input.row_ptr[static_cast<size_t>(n)] != input.edges.size()) {
        return false;
    }

    out_graph->num_nodes = n;
    out_graph->row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out_graph->edge_to.clear();
    out_graph->edge_cost.clear();
    out_graph->edge_to.reserve(input.edges.size());
    out_graph->edge_cost.reserve(input.edges.size());

    std::vector<AiCsrEdge> row_tmp;
    row_tmp.reserve(16u);

    for (int32_t u = 0; u < n; ++u) {
        const uint32_t eb = input.row_ptr[static_cast<size_t>(u)];
        const uint32_t ee = input.row_ptr[static_cast<size_t>(u) + 1u];
        if (ee < eb || ee > input.edges.size()) {
            return false;
        }
        out_graph->row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out_graph->edge_to.size());
        if (eb == ee) {
            continue;
        }

        bool already_clean = true;
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const AiCsrEdge& e = input.edges[ei];
            if (e.cost <= 0LL || e.to >= static_cast<uint32_t>(n) || e.to == static_cast<uint32_t>(u)) {
                already_clean = false;
                break;
            }
            if (ei > eb && e.to <= input.edges[ei - 1u].to) {
                already_clean = false;
                break;
            }
        }

        if (already_clean) {
            for (uint32_t ei = eb; ei < ee; ++ei) {
                out_graph->edge_to.push_back(input.edges[ei].to);
                out_graph->edge_cost.push_back(input.edges[ei].cost);
            }
        } else {
            row_tmp.clear();
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const AiCsrEdge& e = input.edges[ei];
                if (e.cost <= 0LL || e.to >= static_cast<uint32_t>(n)) {
                    return false;
                }
                if (e.to == static_cast<uint32_t>(u)) {
                    continue;
                }
                row_tmp.push_back(e);
            }
            std::sort(row_tmp.begin(), row_tmp.end(), [](const AiCsrEdge& a, const AiCsrEdge& b) {
                if (a.to != b.to) return a.to < b.to;
                return a.cost < b.cost;
            });
            for (size_t i = 0u; i < row_tmp.size(); ++i) {
                if (i == 0u || row_tmp[i].to != row_tmp[i - 1u].to) {
                    out_graph->edge_to.push_back(row_tmp[i].to);
                    out_graph->edge_cost.push_back(row_tmp[i].cost);
                }
            }
        }
    }
    out_graph->row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out_graph->edge_to.size());

    // Check hyperlane symmetry; only allocate separate reverse CSR if modded asymmetric hyperlanes exist
    bool sym = true;
    const uint32_t* const rp = out_graph->row_ptr.data();
    const uint32_t* const et = out_graph->edge_to.data();
    const int64_t*  const ec = out_graph->edge_cost.data();
    for (int32_t u = 0; u < n && sym; ++u) {
        const uint32_t eb = rp[u];
        const uint32_t ee = rp[u + 1];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = et[ei];
            const int64_t  c = ec[ei];
            uint32_t lo = rp[v];
            uint32_t hi = rp[v + 1u];
            bool found = false;
            while (lo < hi) {
                const uint32_t mid = lo + ((hi - lo) >> 1u);
                const uint32_t mt  = et[mid];
                if (mt == static_cast<uint32_t>(u)) {
                    found = (ec[mid] == c);
                    break;
                }
                if (mt < static_cast<uint32_t>(u)) lo = mid + 1u;
                else hi = mid;
            }
            if (!found) {
                sym = false;
                break;
            }
        }
    }

    out_graph->is_symmetric = sym;
    if (sym) {
        out_graph->rev_row_ptr.clear();
        out_graph->rev_row_ptr.shrink_to_fit();
        out_graph->rev_edge_from.clear();
        out_graph->rev_edge_from.shrink_to_fit();
        out_graph->rev_edge_cost.clear();
        out_graph->rev_edge_cost.shrink_to_fit();
    } else {
        const size_t total_e = out_graph->edge_to.size();
        out_graph->rev_row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
        for (size_t ei = 0u; ei < total_e; ++ei) {
            ++out_graph->rev_row_ptr[static_cast<size_t>(et[ei]) + 1u];
        }
        for (int32_t u = 0; u < n; ++u) {
            out_graph->rev_row_ptr[static_cast<size_t>(u) + 1u] += out_graph->rev_row_ptr[static_cast<size_t>(u)];
        }
        out_graph->rev_edge_from.resize(total_e);
        out_graph->rev_edge_cost.resize(total_e);
        std::vector<uint32_t> wpos = out_graph->rev_row_ptr;
        for (int32_t u = 0; u < n; ++u) {
            const uint32_t eb = rp[u];
            const uint32_t ee = rp[u + 1];
            for (uint32_t ei = eb; ei < ee; ++ei) {
                const uint32_t v   = et[ei];
                const uint32_t pos = wpos[v]++;
                out_graph->rev_edge_from[pos] = static_cast<uint32_t>(u);
                out_graph->rev_edge_cost[pos] = ec[ei];
            }
        }
    }

    // Count unique global portal systems (unbounded up to num_nodes — NO 512 cap!)
    std::vector<uint8_t> seen_portal(static_cast<size_t>(n), 0u);
    uint32_t g_cnt = 0u;
    for (int32_t psys : input.global_portal_sys) {
        if (psys >= 0 && psys < n && seen_portal[static_cast<size_t>(psys)] == 0u) {
            seen_portal[static_cast<size_t>(psys)] = 1u;
            ++g_cnt;
        }
    }
    out_graph->num_global_portals = g_cnt;
    return true;
}

bool build_country_bypass_snapshot(
    const GalaxyHyperlaneGraph&              graph,
    const std::vector<AiDirectedBypassEdge>& bypass_edges,
    bool                                     build_weighted,
    CountryBypassSnapshot*                   out_snap)
{
    if (!out_snap) {
        return false;
    }
    const int32_t n = graph.num_nodes;
    if (n <= 0 || n > kAiMaxApspNodes || graph.row_ptr.size() != static_cast<size_t>(n) + 1u) {
        return false;
    }

    out_snap->snap_uid    = g_next_snap_uid.fetch_add(1u, std::memory_order_relaxed);
    out_snap->graph_epoch = graph.epoch;
    out_snap->num_nodes   = n;
    out_snap->k           = 0u;
    out_snap->has_time    = build_weighted;
    out_snap->unsupported = false;

    std::vector<uint32_t> bp_row_ptr(static_cast<size_t>(n) + 1u, 0u);
    std::vector<uint8_t>  is_portal(static_cast<size_t>(n), 0u);
    size_t   valid_bp_edges = 0u;
    uint32_t portal_cnt     = 0u;

    for (const auto& e : bypass_edges) {
        if (e.src_sys < 0 || e.src_sys >= n || e.dst_sys < 0 || e.dst_sys >= n) {
            return false;
        }
        if (e.src_sys == e.dst_sys) {
            continue;
        }
        if (e.weighted_cost <= 0LL) {
            return false;
        }
        ++bp_row_ptr[static_cast<size_t>(e.src_sys) + 1u];
        ++valid_bp_edges;
        if (is_portal[static_cast<size_t>(e.src_sys)] == 0u) {
            is_portal[static_cast<size_t>(e.src_sys)] = 1u;
            ++portal_cnt;
        }
        if (is_portal[static_cast<size_t>(e.dst_sys)] == 0u) {
            is_portal[static_cast<size_t>(e.dst_sys)] = 1u;
            ++portal_cnt;
        }
    }

    out_snap->k = portal_cnt;

    if (valid_bp_edges == 0u) {
        out_snap->fwd_row_ptr = graph.row_ptr;
        out_snap->fwd_to      = graph.edge_to;
        if (build_weighted) {
            out_snap->fwd_cost = graph.edge_cost;
        } else {
            out_snap->fwd_cost.clear();
            out_snap->fwd_cost.shrink_to_fit();
        }

        if (graph.is_symmetric) {
            out_snap->rev_row_ptr = graph.row_ptr;
            out_snap->rev_from    = graph.edge_to;
            if (build_weighted) {
                out_snap->rev_cost = graph.edge_cost;
            } else {
                out_snap->rev_cost.clear();
                out_snap->rev_cost.shrink_to_fit();
            }
        } else {
            out_snap->rev_row_ptr = graph.rev_row_ptr;
            out_snap->rev_from    = graph.rev_edge_from;
            if (build_weighted) {
                out_snap->rev_cost = graph.rev_edge_cost;
            } else {
                out_snap->rev_cost.clear();
                out_snap->rev_cost.shrink_to_fit();
            }
        }
        return true;
    }

    for (int32_t u = 0; u < n; ++u) {
        bp_row_ptr[static_cast<size_t>(u) + 1u] += bp_row_ptr[static_cast<size_t>(u)];
    }

    struct BpTargetCost {
        uint32_t to;
        int64_t  cost;
    };
    std::vector<BpTargetCost> bp_sorted(valid_bp_edges);
    std::vector<uint32_t>     bp_wpos = bp_row_ptr;
    for (const auto& e : bypass_edges) {
        if (e.src_sys == e.dst_sys) {
            continue;
        }
        const uint32_t pos = bp_wpos[static_cast<size_t>(e.src_sys)]++;
        bp_sorted[pos] = { static_cast<uint32_t>(e.dst_sys), e.weighted_cost };
    }

    const size_t max_merged = graph.edge_to.size() + valid_bp_edges;
    out_snap->fwd_row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out_snap->fwd_to.clear();
    out_snap->fwd_cost.clear();
    out_snap->fwd_to.reserve(max_merged);
    if (build_weighted) {
        out_snap->fwd_cost.reserve(max_merged);
    }

    const uint32_t* const h_rp = graph.row_ptr.data();
    const uint32_t* const h_to = graph.edge_to.data();
    const int64_t*  const h_co = graph.edge_cost.data();

    for (int32_t u = 0; u < n; ++u) {
        out_snap->fwd_row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out_snap->fwd_to.size());
        const uint32_t hb = h_rp[u];
        const uint32_t he = h_rp[u + 1];
        const uint32_t bb = bp_row_ptr[static_cast<size_t>(u)];
        const uint32_t be = bp_row_ptr[static_cast<size_t>(u) + 1u];

        if (bb == be) {
            if (hb < he) {
                out_snap->fwd_to.insert(out_snap->fwd_to.end(), h_to + hb, h_to + he);
                if (build_weighted) {
                    out_snap->fwd_cost.insert(out_snap->fwd_cost.end(), h_co + hb, h_co + he);
                }
            }
            continue;
        }

        BpTargetCost* const b_ptr = bp_sorted.data();
        std::sort(b_ptr + bb, b_ptr + be, [](const BpTargetCost& a, const BpTargetCost& b) {
            if (a.to != b.to) return a.to < b.to;
            return a.cost < b.cost;
        });
        uint32_t bu = bb;
        for (uint32_t bi = bb; bi < be; ++bi) {
            if (bu == bb || b_ptr[bi].to != b_ptr[bu - 1u].to) {
                b_ptr[bu++] = b_ptr[bi];
            }
        }

        uint32_t hi = hb;
        uint32_t bi = bb;
        while (hi < he && bi < bu) {
            const uint32_t ht = h_to[hi];
            const uint32_t bt = b_ptr[bi].to;
            if (ht < bt) {
                out_snap->fwd_to.push_back(ht);
                if (build_weighted) {
                    out_snap->fwd_cost.push_back(h_co[hi]);
                }
                ++hi;
            } else if (bt < ht) {
                out_snap->fwd_to.push_back(bt);
                if (build_weighted) {
                    out_snap->fwd_cost.push_back(b_ptr[bi].cost);
                }
                ++bi;
            } else {
                out_snap->fwd_to.push_back(ht);
                if (build_weighted) {
                    out_snap->fwd_cost.push_back((std::min)(h_co[hi], b_ptr[bi].cost));
                }
                ++hi;
                ++bi;
            }
        }
        while (hi < he) {
            out_snap->fwd_to.push_back(h_to[hi]);
            if (build_weighted) {
                out_snap->fwd_cost.push_back(h_co[hi]);
            }
            ++hi;
        }
        while (bi < bu) {
            out_snap->fwd_to.push_back(b_ptr[bi].to);
            if (build_weighted) {
                out_snap->fwd_cost.push_back(b_ptr[bi].cost);
            }
            ++bi;
        }
    }
    out_snap->fwd_row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out_snap->fwd_to.size());

    const size_t total_e = out_snap->fwd_to.size();
    if (out_snap->fwd_to.capacity() > total_e + 256u) {
        out_snap->fwd_to.shrink_to_fit();
        if (build_weighted) {
            out_snap->fwd_cost.shrink_to_fit();
        }
    }
    if (!build_weighted) {
        out_snap->fwd_cost.shrink_to_fit();
    }

    // Build Reverse CSR via exact 2-pass linear CSR transpose (zero sorting needed!)
    out_snap->rev_row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    const uint32_t* const f_rp = out_snap->fwd_row_ptr.data();
    const uint32_t* const f_to = out_snap->fwd_to.data();
    const int64_t*  const f_co = build_weighted ? out_snap->fwd_cost.data() : nullptr;

    for (size_t ei = 0u; ei < total_e; ++ei) {
        ++out_snap->rev_row_ptr[static_cast<size_t>(f_to[ei]) + 1u];
    }
    for (int32_t u = 0; u < n; ++u) {
        out_snap->rev_row_ptr[static_cast<size_t>(u) + 1u] += out_snap->rev_row_ptr[static_cast<size_t>(u)];
    }

    out_snap->rev_from.resize(total_e);
    if (build_weighted) {
        out_snap->rev_cost.resize(total_e);
    } else {
        out_snap->rev_cost.clear();
        out_snap->rev_cost.shrink_to_fit();
    }

    std::vector<uint32_t> rev_wpos = out_snap->rev_row_ptr;
    uint32_t* const r_fr = out_snap->rev_from.data();
    int64_t*  const r_co = build_weighted ? out_snap->rev_cost.data() : nullptr;

    for (int32_t u = 0; u < n; ++u) {
        const uint32_t eb = f_rp[u];
        const uint32_t ee = f_rp[u + 1];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v   = f_to[ei];
            const uint32_t pos = rev_wpos[v]++;
            r_fr[pos] = static_cast<uint32_t>(u);
            if (build_weighted) {
                r_co[pos] = f_co[ei];
            }
        }
    }

    return true;
}

AiDistResult query_portal_weighted(
    const GalaxyHyperlaneGraph&  graph,
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen)
{
    (void)graph;
    const int32_t n = snap.num_nodes;
    if (snap.unsupported || !snap.has_time || src_sys < 0 || src_sys >= n || dst_sys < 0 || dst_sys >= n) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    if (src_sys == dst_sys) {
        return { 0LL, 0u, 0u, 0u };
    }

    if (!tls_cache) {
        AiBidirScratch local_sc;
        return run_bidir_weighted(snap, src_sys, dst_sys, local_sc);
    }

    AiQueryScratch* const sc = ensure_query_scratch(tls_cache);
    const uint64_t suid = snap.snap_uid;
    const uint64_t qseq = ++tls_cache->query_clock;

    // 1. Check 8-slot Resumable Cache for matching Forward (anchor == src) or Reverse (anchor == dst)
    for (size_t s = 0u; s < AiThreadCache::kResumableSlots; ++s) {
        AiResumableSlotMeta& m = tls_cache->slots[s];
        if (m.snap == &snap && m.snap_uid == suid && m.tls_gen == tls_cache_gen && m.mode == 0u) {
            if (m.dir == 0u && m.anchor == src_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return query_resumable_weighted_slot(snap, sc->slots[s], 0u, dst_sys);
            }
            if (m.dir == 1u && m.anchor == dst_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return query_resumable_weighted_slot(snap, sc->slots[s], 1u, src_sys);
            }
        }
    }

    ++tls_cache->dst_cache_misses;

    // 2. Check 32-entry recent-anchor tag filters -> 2nd touch within recent window promotes to Resumable Cache!
    if (lookup_recent_tag(tls_cache->recent_src, suid, tls_cache_gen, qseq, src_sys, 0u, 0u)) {
        const size_t ev = pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        init_resumable_weighted_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, src_sys, 0u);
        ++tls_cache->queries_resumable_promoted;
        return query_resumable_weighted_slot(snap, sc->slots[ev], 0u, dst_sys);
    }
    if (lookup_recent_tag(tls_cache->recent_dst, suid, tls_cache_gen, qseq, dst_sys, 0u, 1u)) {
        insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 0u, 0u);
        const size_t ev = pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        init_resumable_weighted_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, dst_sys, 1u);
        ++tls_cache->queries_resumable_promoted;
        return query_resumable_weighted_slot(snap, sc->slots[ev], 1u, src_sys);
    }

    // 3. Cold 1st touch: record anchors in 32-entry tag filters & run Bidirectional 4-ary Heap Dijkstra!
    insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 0u, 0u);
    insert_recent_tag(tls_cache->recent_dst, tls_cache->recent_dst_hand, suid, tls_cache_gen, qseq, dst_sys, 0u, 1u);
    ++tls_cache->queries_bidir_cold;
    return run_bidir_weighted(snap, src_sys, dst_sys, sc->bidir);
}

AiDistResult query_portal_hops(
    const GalaxyHyperlaneGraph&  graph,
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen)
{
    (void)graph;
    const int32_t n = snap.num_nodes;
    if (snap.unsupported || src_sys < 0 || src_sys >= n || dst_sys < 0 || dst_sys >= n) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    if (src_sys == dst_sys) {
        return { 0LL, 0u, 0u, 0u };
    }

    if (!tls_cache) {
        AiBidirScratch local_sc;
        return run_bidir_hops(snap, src_sys, dst_sys, local_sc);
    }

    AiQueryScratch* const sc = ensure_query_scratch(tls_cache);
    const uint64_t suid = snap.snap_uid;
    const uint64_t qseq = ++tls_cache->query_clock;

    // 1. Check 8-slot Resumable BFS Cache for matching Forward (src) or Reverse (dst)
    for (size_t s = 0u; s < AiThreadCache::kResumableSlots; ++s) {
        AiResumableSlotMeta& m = tls_cache->slots[s];
        if (m.snap == &snap && m.snap_uid == suid && m.tls_gen == tls_cache_gen && m.mode == 1u) {
            if (m.dir == 0u && m.anchor == src_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return query_resumable_hops_slot(snap, sc->slots[s], 0u, dst_sys);
            }
            if (m.dir == 1u && m.anchor == dst_sys) {
                m.lru_tick = ++tls_cache->lru_clock;
                ++tls_cache->dst_cache_hits;
                return query_resumable_hops_slot(snap, sc->slots[s], 1u, src_sys);
            }
        }
    }

    ++tls_cache->dst_cache_misses;

    // 2. Check 32-entry recent-anchor tag filters -> 2nd touch within recent window promotes to Resumable BFS Cache!
    if (lookup_recent_tag(tls_cache->recent_src, suid, tls_cache_gen, qseq, src_sys, 1u, 0u)) {
        const size_t ev = pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        init_resumable_hops_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, src_sys, 0u);
        ++tls_cache->queries_resumable_promoted;
        return query_resumable_hops_slot(snap, sc->slots[ev], 0u, dst_sys);
    }
    if (lookup_recent_tag(tls_cache->recent_dst, suid, tls_cache_gen, qseq, dst_sys, 1u, 1u)) {
        insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 1u, 0u);
        const size_t ev = pick_resumable_evict_slot(tls_cache, tls_cache_gen);
        init_resumable_hops_slot(
            tls_cache->slots[ev], sc->slots[ev], snap, tls_cache_gen, ++tls_cache->lru_clock, dst_sys, 1u);
        ++tls_cache->queries_resumable_promoted;
        return query_resumable_hops_slot(snap, sc->slots[ev], 1u, src_sys);
    }

    // 3. Cold 1st touch: record anchors & run unweighted Bidirectional Level-BFS!
    insert_recent_tag(tls_cache->recent_src, tls_cache->recent_src_hand, suid, tls_cache_gen, qseq, src_sys, 1u, 0u);
    insert_recent_tag(tls_cache->recent_dst, tls_cache->recent_dst_hand, suid, tls_cache_gen, qseq, dst_sys, 1u, 1u);
    ++tls_cache->queries_bidir_cold;
    return run_bidir_hops(snap, src_sys, dst_sys, sc->bidir);
}

void compute_lpt_order(const uint64_t* weights, int32_t count, int32_t* out_order) {
    if (!out_order || count <= 0) return;
    for (int32_t i = 0; i < count; ++i) {
        out_order[i] = i;
    }
    if (!weights || count < 2) return;
    std::sort(out_order, out_order + count, [weights](int32_t a, int32_t b) {
        if (weights[a] != weights[b]) return weights[a] > weights[b];
        return a < b;
    });
}

uint64_t parse_ai_verify_limit(const wchar_t* value) {
    if (!value || value[0] == L'\0') return 0u;
    if (_wcsicmp(value, L"0") == 0 || _wcsicmp(value, L"false") == 0 || _wcsicmp(value, L"off") == 0) {
        return 0u;
    }
    if (_wcsicmp(value, L"all") == 0) return UINT64_MAX;
    if (_wcsicmp(value, L"1") == 0 || _wcsicmp(value, L"true") == 0 || _wcsicmp(value, L"on") == 0) {
        return 256u;
    }
    wchar_t* endp = nullptr;
    const unsigned long long parsed = std::wcstoull(value, &endp, 10);
    if (endp == value) return 0u;
    return static_cast<uint64_t>(parsed);
}

size_t get_ai_verify_table(const AiHookVerifyEntry** out_entries) {
    if (out_entries) *out_entries = kAiVerifyTable;
    return sizeof(kAiVerifyTable) / sizeof(kAiVerifyTable[0]);
}

size_t get_sum_country_patches(const SumCountryPatchSpec** out_patches) noexcept {
    if (out_patches) *out_patches = kSumCountryPatchSpecs;
    return sizeof(kSumCountryPatchSpecs) / sizeof(kSumCountryPatchSpecs[0]);
}

// ============================================================================
// Unified Production Runtime State (Stage 3B + Stage 4 AI)
// ============================================================================
namespace {

using GetBypassDistFn      = AiDistResult* (__fastcall*)(void* country, AiDistResult* out, void* src, void* dst);
using ComputeNearestBpFn   = void          (__fastcall*)(void* a1, void* a2, void* a3);
// v3.14 0x0091acc0 8-argument ABI (verified at 0x0091acf4..0x0091ad69):
//   rcx, edx, r8b=is_serial, r9=arr_ptr, [rsp+0x28]=arg5, [rsp+0x30]=p_begin, [rsp+0x38]=p_end, [rsp+0x40]=p_mode
using AiParallelTptNFn     = void (__fastcall*)(
    void*          rcx,
    int32_t        edx,
    uint8_t        is_serial_r8,
    void**         arr_ptr_r9,
    void*          arg5_sp28,
    const int32_t* p_begin_sp30,
    const int32_t* p_end_sp38,
    const int32_t* p_mode_sp40);
// v3.14 0x0091b270 3-argument async task-builder ABI (returns before WaitTask!):
using AiParallelTpt1Fn     = void** (__fastcall*)(void** out_task_rcx, const int32_t* range_rdx, void** arr_ptr_r8);
using DiploParallelChunkFn = void   (__fastcall*)(void* ctx, void* range);

using AiFindSafePathFn     = int64_t* (__fastcall*)(int64_t* out_cost, void* src_sys, void* dst_sys, void* out_path, const void* ctx);
// v3.14 0x0044b110 4-argument ABI: (bp, country, int32_t mode_r8, void* out_reason_r9)
using BypassCanUse4Fn      = uint8_t  (__fastcall*)(const void* bypass, const void* country, int32_t mode_r8, void* out_reason_r9);
using CountryCanEnterSysFn = uint8_t  (__fastcall*)(const void* country, const void* sys);
using AiSafePassPredFn     = int32_t  (__fastcall*)(const void* sys, const void* ctx);
using AiSafeEdgeCostFn     = int64_t* (__fastcall*)(int64_t* out_cost, const void* sys_u, const void* sys_v, int32_t edge_idx, const void* ctx);
using PdxPtrArrInsertFn    = void     (__fastcall*)(void* arr, int32_t idx, void** val_ptr);

using FleetFindPathFn      = int64_t* (__fastcall*)(int64_t* out_cost, void* src_sys, void* dst_sys, void* out_list, const void* ctx, const void* extra);
using FleetHyperAllowFn    = uint8_t  (__fastcall*)(const void* sys_u, const void* sys_v, const void* ctx);
using FleetPassPredFn      = int32_t  (__fastcall*)(const void* sys_v, const void* ctx, const void* extra);
using FleetEdgeCostFn      = int64_t* (__fastcall*)(int64_t* out_cost, const void* sys_u, const void* sys_v, int32_t edge_idx, const void* ctx);
using FleetPathEmitListFn  = int64_t* (__fastcall*)(const S4AiPathNode32* dst_node, void* unused_rdx, void* out_list);
using CountryHazardCheckFn = uint8_t  (__fastcall*)(const void* country, const void* sys_v, int32_t cloak_field);

using TriggerEvalFn        = uint8_t  (__fastcall*)(void* trig, void* scope);

struct alignas(32) TrigVtableEntry {
    uintptr_t     vtable  = 0;
    uint64_t      mask    = 0;
    TriggerEvalFn eval_fn = nullptr;
    uint8_t       kind    = kTrigKindEmpty;
    uint8_t       pad[7]  = {};
};
static_assert(sizeof(TrigVtableEntry) == 32, "TrigVtableEntry must be 32 bytes");

#pragma warning(push)
#pragma warning(disable: 4324)

struct alignas(128) S4AiThreadStats {
    uint64_t safepath_calls       = 0;
    uint64_t safepath_cache_hits  = 0;
    uint64_t safepath_resumed     = 0;
    uint64_t safepath_fresh       = 0;
    uint64_t safepath_fallbacks   = 0;
    uint64_t bypass_canuse_calls  = 0;
    uint64_t bypass_canuse_hits   = 0;

    uint64_t fleetpath_calls      = 0;
    uint64_t fleetpath_cache_hits = 0;
    uint64_t fleetpath_resumed    = 0;
    uint64_t fleetpath_fresh      = 0;
    uint64_t fleetpath_fallbacks  = 0;

    uint64_t trig_eval_calls      = 0;
    uint64_t trig_and_calls       = 0;
    uint64_t trig_or_calls        = 0;
    uint64_t trig_nor_calls       = 0;
    uint64_t trig_nand_calls      = 0;
    uint64_t trig_nodes_fast      = 0;
    uint64_t trig_table_misses    = 0;
    uint64_t trig_scope_fallbacks = 0;

    uint64_t verify_checks        = 0;
    uint64_t verify_mismatches    = 0;
};

struct S4AiBypassCache {
    uint64_t    ai_epoch = 0;
    const void* country  = nullptr;
    uint32_t    gen      = 0;
    uint32_t    slot_gen[kBypassCacheCap];
    uint8_t     slot_val[kBypassCacheCap];
};

struct S4AiSafePathScratch {
    S4AiPathNode32 nodes[kMaxPathNodes];
    S4AiHeapEntry  heap_buf[kMaxPathNodes];
    uint32_t       node_gen[kMaxPathNodes];
    int16_t        heap_pos[kMaxPathNodes];
    uint8_t        state[kMaxPathNodes];     // 0=unvisited, 1=open, 2=settled, 3=impassable

    uint32_t       pass_gen[kMaxPathNodes];
    uint8_t        pass_val[kMaxPathNodes];  // 0=passable, 1=skip_edge, 2=impassable
    uint32_t       enter_gen[kMaxPathNodes];
    uint8_t        enter_val[kMaxPathNodes];
    uint32_t       cost_gen[kMaxPathNodes];
    int64_t        cost_val[kMaxPathNodes];

    uint32_t       cur_node_gen    = 0;
    uint32_t       cur_pass_gen    = 0;
    uint32_t       cur_enter_gen   = 0;
    uint32_t       cur_cost_gen    = 0;

    uint64_t       pass_epoch      = 0;
    const void*    pass_country    = nullptr;
    int64_t        pass_power      = 0;
    int32_t        pass_cloak      = 0;

    uint64_t       enter_epoch     = 0;
    const void*    enter_country   = nullptr;

    uint64_t       cost_epoch      = 0;
    const void*    cost_country    = nullptr;

    bool           resumable_valid = false;
    bool           exhausted       = false;
    uint64_t       res_epoch       = 0;
    int32_t        res_num_sys     = 0;
    int32_t        res_src_idx     = -1;
    void*          res_src_sys     = nullptr;
    const void*    res_country     = nullptr;
    int64_t        res_power       = 0;
    int32_t        res_cloak       = 0;
    int32_t        paused_node     = -1;
    int32_t        heap_size       = 0;
};

struct S4AiFleetPathScratch {
    S4AiPathNode32 nodes[kMaxPathNodes];
    S4AiHeapEntry  heap_buf[kMaxPathNodes];
    uint32_t       node_gen[kMaxPathNodes];
    int16_t        heap_pos[kMaxPathNodes];
    uint8_t        state[kMaxPathNodes];

    uint32_t       pass_gen[kMaxPathNodes];
    uint8_t        pass_val[kMaxPathNodes];

    uint32_t       cur_node_gen     = 0;
    uint32_t       cur_pass_gen     = 0;

    bool           resumable_valid  = false;
    bool           exhausted        = false;
    uint8_t        res_variant      = 0;
    uint64_t       res_epoch        = 0;
    int32_t        res_num_sys      = 0;
    int32_t        res_src_idx      = -1;
    void*          res_src_sys      = nullptr;
    uint64_t       res_ctx_words[3] = {}; // v3.14 ctx is 24 bytes (3 qwords)!
    const void*    res_extra_ptr    = nullptr;
    uint32_t       res_extra_u32    = 0;
    int32_t        paused_node      = -1;
    int32_t        heap_size        = 0;
};

// Unified per-thread slot sharing ONE Win32 TLS index across Stage 3B & Stage 4 AI!
struct alignas(128) UnifiedAiThreadSlot {
    AiThreadCache         portal_cache{};
    S4AiThreadStats       s4_stats{};
    uint32_t              s4_verify_counter = 0;
    uint32_t              trig_verify_depth = 0;
    S4AiBypassCache       bypass_cache{};
    S4AiSafePathScratch*  safepath_sc       = nullptr;
    S4AiFleetPathScratch* fleetpath_sc      = nullptr;
};

enum class CountrySnapKind : uint8_t {
    Standard = 0, // Weighted (0x0057a5b0) & Hops (0x0057a9c0)
    NoRelay  = 1, // Hops excluding [0x02af1ac8]->[+0x70] type ID (0x0057add0)
    AlwaysBp = 2, // Hops including always-usable bypasses (0x0057b1e0)
};

struct SharedSnapshotPoolEntry {
    uint64_t                                     graph_epoch      = 0;
    uint64_t                                     bypass_hash      = 0;
    CountrySnapKind                              kind             = CountrySnapKind::Standard;
    int32_t                                      excluded_type_id = -1;
    std::vector<uint32_t>                        sorted_ub;
    std::shared_ptr<const CountryBypassSnapshot> snap;
};

struct alignas(64) CountryPortalSlot {
    SRWLOCK                                      lock             = SRWLOCK_INIT;
    std::atomic<const CountryBypassSnapshot*>    snap_standard    { nullptr };
    std::atomic<const CountryBypassSnapshot*>    snap_no_relay    { nullptr };
    std::atomic<const CountryBypassSnapshot*>    snap_always_bp   { nullptr };
    std::atomic<uint64_t>                        tick_gen_std     { 0u };
    std::atomic<uint64_t>                        tick_gen_norelay { 0u };
    std::atomic<uint64_t>                        tick_gen_always  { 0u };
    std::shared_ptr<const CountryBypassSnapshot> owned_standard;
    std::shared_ptr<const CountryBypassSnapshot> owned_no_relay;
    std::shared_ptr<const CountryBypassSnapshot> owned_always_bp;
};

struct AiRuntimeState {
    bool      enabled          = false;
    bool      installed        = false;
    bool      bypass_dist_on   = false;
    bool      lpt_on           = false;
    bool      opinion_tls_on   = false;
    bool      s4_safepath_on   = false;
    bool      s4_fleetpath_on  = false;
    bool      s4_monthly_on    = false;
    bool      s4_trigger_on    = false;

    uintptr_t exe_base         = 0;
    uint32_t  physical_cores   = 0;
    MtLogFn   log_fn           = nullptr;
    int64_t   qpc_freq         = 1;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;

    // Unified Win32 TLS + direct TEB inline slot read
    DWORD                            tls_idx      = TLS_OUT_OF_INDEXES;
    bool                             fast_teb_tls = false;
    std::atomic<uint32_t>            slot_count   { 0u };
    std::atomic<UnifiedAiThreadSlot*> slots[kMaxAiThreads]{};
    S4AiThreadStats                  s4_overflow_stats{};

    // Stage 3B Sparse CSR Graph & Country Snapshot Lifecycle
    std::atomic<uint64_t>               topology_epoch        { 1u };
    std::atomic<uint64_t>               ai_tick_gen           { 0u };
    std::atomic<uint32_t>               in_update_ai          { 0u };
    std::atomic<uint64_t>               tls_cache_gen         { 1u };
    std::atomic<GalaxyHyperlaneGraph*>  active_graph          { nullptr };
    SRWLOCK                             graph_build_lock      = SRWLOCK_INIT;

    // Cross-country shared snapshot deduplication pool (open-border countries share 1 CSR!)
    SRWLOCK                              shared_snap_lock     = SRWLOCK_INIT;
    uint64_t                             shared_pool_epoch    = 0;
    std::vector<SharedSnapshotPoolEntry> shared_snap_pool;

    SRWLOCK                                                   retire_lock = SRWLOCK_INIT;
    std::vector<GalaxyHyperlaneGraph*>                        retired_graphs;
    std::vector<std::shared_ptr<const CountryBypassSnapshot>> retired_country_snaps;

    CountryPortalSlot                   country_slots[kMaxCountrySlots];

    // Persistent LPT sorted buffer (0x0091b270 is async & returns BEFORE WaitTask, so NEVER use stack vector!)
    uint64_t                            last_lpt_ai_epoch     = UINT64_MAX;
    void*                               lpt_sorted_buf[kMaxLptCountries]{};
    void*                               lpt_sorted_ptr        = nullptr;

    // Stage 3B Global Telemetry
    std::atomic<uint64_t> graph_builds             { 0u };
    std::atomic<int64_t>  graph_build_qpc_total    { 0 };
    std::atomic<uint32_t> last_num_nodes           { 0u };
    std::atomic<uint32_t> last_num_global_portals  { 0u };
    std::atomic<uint64_t> country_matrix_builds    { 0u };
    std::atomic<uint64_t> country_snap_dedup_hits  { 0u };
    std::atomic<uint64_t> country_snap_unsupported { 0u };
    std::atomic<uint64_t> lpt_dispatches           { 0u };
    std::atomic<uint64_t> lpt_countries_sorted     { 0u };

    uint64_t              verify_limit            = 0u;
    std::atomic<uint64_t> verify_checked          { 0u };
    std::atomic<uint64_t> verify_mismatches       { 0u };
    std::atomic<uint32_t> verify_logged           { 0u };

    // Stage 4 Verification & Trigger Vtable Hash Table
    uint32_t              s4_verify_every         = 0u;
    std::atomic<uint32_t> s4_verify_logs_emitted  { 0u };

    uintptr_t             text_lo                 = 0;
    uintptr_t             text_hi                 = 0;
    uintptr_t             rdata_lo                = 0;
    uintptr_t             rdata_hi                = 0;
    uintptr_t             va_trigger_eval         = 0;
    uintptr_t             va_trigger_chk_scope    = 0;
    uintptr_t             va_composite_check_sync = 0;
    bool                  uaf_guard_on            = false;
    uint32_t              check_sync_vt_patched   = 0;
    uintptr_t*            patched_check_sync_slots[256]{};
    std::atomic<uint32_t> uaf_children_sanitized  { 0u };
    uint32_t              trig_vtables_indexed    = 0;
    uint32_t              trig_vtables_and        = 0;
    uint32_t              trig_vtables_or         = 0;
    uint32_t              trig_vtables_nor        = 0;
    uint32_t              trig_vtables_nand       = 0;
    uint32_t              trig_vtables_scripted   = 0;
    uint32_t              trig_vtables_leaf       = 0;
    TrigVtableEntry       trig_table[kTrigTableSize];

    // Original Trampolines
    GetBypassDistFn       orig_dist_weighted      = nullptr;
    GetBypassDistFn       orig_dist_hops          = nullptr;
    GetBypassDistFn       orig_dist_norelay       = nullptr;
    GetBypassDistFn       orig_dist_alwaysbp      = nullptr;
    ComputeNearestBpFn    orig_nearest_bypass     = nullptr;
    AiParallelTptNFn      orig_ai_tptn            = nullptr;
    AiParallelTpt1Fn      orig_ai_tpt1            = nullptr;
    DiploParallelChunkFn  orig_diplo_chunk        = nullptr;

    AiFindSafePathFn      orig_ai_find_safe_path  = nullptr;
    BypassCanUse4Fn       orig_bypass_can_use     = nullptr;
    FleetFindPathFn       orig_fleet_path_std     = nullptr;
    FleetFindPathFn       orig_fleet_path_alt     = nullptr;

    TriggerEvalFn         orig_trigger_eval       = nullptr;
    TriggerEvalFn         orig_and_trigger_eval   = nullptr;
    TriggerEvalFn         orig_or_trigger_eval    = nullptr;
    TriggerEvalFn         orig_nor_trigger_eval   = nullptr;
    TriggerEvalFn         orig_nand_trigger_eval  = nullptr;

    // Direct Internal Game Helper Pointers
    CountryCanEnterSysFn  fn_country_can_enter    = nullptr;
    AiSafePassPredFn      fn_ai_safe_pass_pred    = nullptr;
    AiSafeEdgeCostFn      fn_ai_safe_edge_cost    = nullptr;
    PdxPtrArrInsertFn     fn_pdx_ptr_arr_insert   = nullptr;

    FleetHyperAllowFn     fn_fleet_hyper_allow    = nullptr;
    FleetPassPredFn       fn_fleet_pass_std       = nullptr;
    FleetPassPredFn       fn_fleet_pass_alt       = nullptr;
    FleetEdgeCostFn       fn_fleet_edge_cost      = nullptr;
    FleetPathEmitListFn   fn_fleet_emit_list      = nullptr;
    CountryHazardCheckFn  fn_country_hazard_check = nullptr;
};

#pragma warning(pop)

AiRuntimeState g_ai{};

void ai_logf(const char* fmt, ...) {
    if (!g_ai.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_ai.log_fn("%s", buf);
}

inline UnifiedAiThreadSlot* get_thread_slot_fast() noexcept {
    const DWORD idx = g_ai.tls_idx;
    if (idx == TLS_OUT_OF_INDEXES) return nullptr;
    void* raw = nullptr;
    if (g_ai.fast_teb_tls) {
        raw = reinterpret_cast<void*>(__readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u)));
    } else {
        const DWORD saved_err = GetLastError();
        raw = TlsGetValue(idx);
        SetLastError(saved_err);
    }
    if (raw != nullptr) {
        return static_cast<UnifiedAiThreadSlot*>(raw);
    }

    const DWORD saved_err = GetLastError();
    const uint32_t slot_id = g_ai.slot_count.fetch_add(1u, std::memory_order_relaxed);
    if (slot_id >= kMaxAiThreads) {
        g_ai.slot_count.fetch_sub(1u, std::memory_order_relaxed);
        SetLastError(saved_err);
        return nullptr;
    }
    void* mem = VirtualAlloc(nullptr, sizeof(UnifiedAiThreadSlot), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        SetLastError(saved_err);
        return nullptr;
    }
    auto* slot = new (mem) UnifiedAiThreadSlot();
    g_ai.slots[slot_id].store(slot, std::memory_order_release);
    TlsSetValue(idx, slot);
    SetLastError(saved_err);
    return slot;
}

inline AiThreadCache* get_or_alloc_ai_tls() noexcept {
    UnifiedAiThreadSlot* s = get_thread_slot_fast();
    return s ? &s->portal_cache : nullptr;
}

inline S4AiThreadStats* get_s4_thread_stats(UnifiedAiThreadSlot** out_slot = nullptr) noexcept {
    UnifiedAiThreadSlot* s = get_thread_slot_fast();
    if (out_slot) *out_slot = s;
    return s ? &s->s4_stats : &g_ai.s4_overflow_stats;
}

inline S4AiSafePathScratch* ensure_safepath_scratch(UnifiedAiThreadSlot* slot) noexcept {
    if (!slot) return nullptr;
    if (slot->safepath_sc) return slot->safepath_sc;
    const DWORD saved_err = GetLastError();
    void* mem = VirtualAlloc(nullptr, sizeof(S4AiSafePathScratch), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    SetLastError(saved_err);
    slot->safepath_sc = static_cast<S4AiSafePathScratch*>(mem);
    return slot->safepath_sc;
}

inline S4AiFleetPathScratch* ensure_fleetpath_scratch(UnifiedAiThreadSlot* slot) noexcept {
    if (!slot) return nullptr;
    if (slot->fleetpath_sc) return slot->fleetpath_sc;
    const DWORD saved_err = GetLastError();
    void* mem = VirtualAlloc(nullptr, sizeof(S4AiFleetPathScratch), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    SetLastError(saved_err);
    slot->fleetpath_sc = static_cast<S4AiFleetPathScratch*>(mem);
    return slot->fleetpath_sc;
}

inline bool should_s4_verify_sample(UnifiedAiThreadSlot* slot) noexcept {
    const uint32_t every = g_ai.s4_verify_every;
    if (every == 0u) return false;
    if (every == 1u) return true;
    if (!slot) return false;
    return ((++slot->s4_verify_counter) % every) == 0u;
}

inline const uint8_t* read_global_ptr(uint32_t rva) noexcept {
    return *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + rva);
}

static inline const uint8_t* lookup_pool_entity(
    const uint8_t* pool,
    uint32_t       handle,
    size_t         entity_handle_offset,
    const uint8_t* null_sentinel) noexcept
{
    if (!pool) return nullptr;
    const uint32_t idx = handle & 0x00FFFFFFu;
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + ai_rva::kPoolCapacityOffset);
    if (idx >= cap) return nullptr;
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + ai_rva::kPoolSlotsOffset);
    if (!slots) return nullptr;
    const uint8_t* ent = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
    if (!ent || ent == null_sentinel) return nullptr;
    if (*reinterpret_cast<const uint32_t*>(ent + entity_handle_offset) != handle) return nullptr;
    return ent;
}

template <size_t kHandleOff>
inline const uint8_t* resolve_pool_obj(const uint8_t* pool, const uint8_t* null_obj, uint32_t handle) noexcept {
    if (pool != nullptr) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + ai_rva::kPoolCapacityOffset);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + ai_rva::kPoolSlotsOffset);
            if (slots) {
                const uint8_t* obj = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj != nullptr && *reinterpret_cast<const uint32_t*>(obj + kHandleOff) == handle) {
                    return obj;
                }
            }
        }
    }
    return null_obj;
}

// Read-only active UpdateAI window + epoch detection (matches v3.14 globals 0x02284928 & 0x02c16e28)
inline bool query_in_parallel_ai(uint64_t* out_epoch) noexcept {
    const uint8_t in_ai = *reinterpret_cast<const volatile uint8_t*>(
        g_ai.exe_base + ai_rva::kInParallelUpdateAiFlag);
    if (in_ai == 0u && g_ai.in_update_ai.load(std::memory_order_relaxed) == 0u) {
        return false;
    }
    const void* op_cache = *reinterpret_cast<void* const volatile*>(
        g_ai.exe_base + ai_rva::kGlobalAiOpinionCache);
    if (op_cache == nullptr) return false;

    const uint32_t ai_gen = *reinterpret_cast<const volatile uint32_t*>(
        g_ai.exe_base + ai_rva::kAiGenCounter);
    const uint8_t* gs = read_global_ptr(ai_rva::kGameStatePtr);
    const uint32_t date_ticks = gs ? *reinterpret_cast<const volatile uint32_t*>(gs + ai_rva::kGameStateDateTicksOff) : 0u;
    *out_epoch = (static_cast<uint64_t>(date_ticks) << 32) | static_cast<uint64_t>(ai_gen);
    return true;
}

// ============================================================================
// Stage 3B: Portal-Decomposition Bypass Distance Detours (4 Query Modes)
// ============================================================================

static inline bool is_valid_gal_obj_ptr(
    const uint8_t* gal_pool,
    const uint8_t* null_gal,
    const uint8_t* sys_ptr,
    int32_t        num_nodes,
    int32_t*       out_idx) noexcept
{
    if (!gal_pool || !sys_ptr || sys_ptr == null_gal) return false;
    const uint32_t handle = *reinterpret_cast<const uint32_t*>(sys_ptr + ai_rva::kGalObjHandleOffset);
    const uint32_t idx    = handle & 0x00FFFFFFu;
    if (idx >= static_cast<uint32_t>(num_nodes)) return false;
    const int16_t s16 = static_cast<int16_t>(handle & 0xFFFFu);
    if (s16 < 0 || static_cast<int32_t>(s16) != static_cast<int32_t>(idx)) return false;
    const uint8_t* resolved = lookup_pool_entity(gal_pool, handle, ai_rva::kGalObjHandleOffset, null_gal);
    if (resolved != sys_ptr) return false;
    *out_idx = static_cast<int32_t>(idx);
    return true;
}

static bool extract_stellaris_hyperlane_input(
    uintptr_t              exe_base,
    int64_t*               out_base_cost,
    int64_t*               out_base_speed,
    AiHyperlaneGraphInput* out_input)
{
    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullBypassPtr);
    const uint8_t* gs       = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGameStatePtr);
    if (!gal_pool) return false;

    const uint32_t cap    = *reinterpret_cast<const uint32_t*>(gal_pool + ai_rva::kPoolCapacityOffset);
    const int32_t  max_id = *reinterpret_cast<const int32_t*>(gal_pool + ai_rva::kPoolMaxIdOffset);
    // Match 0x00580ac0 / 0x005816e0 / 0x00582260 / 0x00582e20 system bound ([gs + 0x544]) when available:
    const int32_t  gs_cnt = gs ? *reinterpret_cast<const int32_t*>(gs + ai_rva::kGameStateSystemsCntOff) : 0;
    const int32_t  n      = (gs_cnt > 0) ? gs_cnt : (max_id + 1);
    if (n <= 0 || n > kAiMaxApspNodes || static_cast<uint32_t>(n) > cap) return false;
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(gal_pool + ai_rva::kPoolSlotsOffset);
    if (!slots) return false;

    const int64_t base_cost  = *reinterpret_cast<const int64_t*>(exe_base + ai_rva::kHyperlaneBaseCostPtr);
    const int64_t base_speed = *reinterpret_cast<const int64_t*>(exe_base + ai_rva::kHyperlaneBaseSpeedPtr);
    *out_base_cost  = base_cost;
    *out_base_speed = base_speed;

    out_input->num_nodes = n;
    out_input->row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out_input->edges.clear();
    out_input->global_portal_sys.clear();
    out_input->is_symmetric = false;

    std::vector<uint8_t> has_portal(static_cast<size_t>(n), 0u);
    std::vector<AiCsrEdge> tmp_edges;
    tmp_edges.reserve(16u);

    for (int32_t u = 0; u < n; ++u) {
        out_input->row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out_input->edges.size());
        const uint8_t* sys = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(u) * 16u + 8u);
        if (!sys || sys == null_gal) continue;
        const uint32_t sys_handle = *reinterpret_cast<const uint32_t*>(sys + ai_rva::kGalObjHandleOffset);
        if ((sys_handle & 0x00FFFFFFu) != static_cast<uint32_t>(u)) continue;

        const int32_t hcnt = *reinterpret_cast<const int32_t*>(sys + ai_rva::kGalObjHyperCntOffset);
        if (hcnt > 0) {
            const uint8_t* hdata = *reinterpret_cast<const uint8_t* const*>(sys + ai_rva::kGalObjHyperDataOffset);
            if (!hdata) return false;
            tmp_edges.clear();
            for (int32_t i = 0; i < hcnt; ++i) {
                const uint8_t* eptr = hdata + static_cast<size_t>(i) * ai_rva::kHyperlaneStride;
                const uint32_t th   = *reinterpret_cast<const uint32_t*>(eptr + ai_rva::kHyperlaneTargetOffset);
                const int16_t  ts16 = static_cast<int16_t>(th & 0xFFFFu);
                if (ts16 < 0 || static_cast<int32_t>(ts16) >= n || static_cast<int32_t>(ts16) == u) continue;
                const uint32_t tidx = static_cast<uint32_t>(ts16);
                if ((th & 0x00FFFFFFu) != tidx) continue;
                const uint8_t* tsys = lookup_pool_entity(gal_pool, th, ai_rva::kGalObjHandleOffset, null_gal);
                if (!tsys) continue;
                const int64_t raw_w = *reinterpret_cast<const int64_t*>(eptr + ai_rva::kHyperlaneWeightOffset);
                const int64_t cost  = ai_calc_hyperlane_travel_cost(raw_w, base_cost, base_speed);
                if (cost <= 0LL) return false;
                tmp_edges.push_back({ cost, tidx, 0u });
            }
            if (!tmp_edges.empty()) {
                std::sort(tmp_edges.begin(), tmp_edges.end(), [](const AiCsrEdge& a, const AiCsrEdge& b) {
                    if (a.to != b.to) return a.to < b.to;
                    return a.cost < b.cost;
                });
                size_t wpos = 0u;
                for (size_t r = 0u; r < tmp_edges.size(); ++r) {
                    if (wpos == 0u || tmp_edges[r].to != tmp_edges[wpos - 1u].to) {
                        tmp_edges[wpos++] = tmp_edges[r];
                    }
                }
                out_input->edges.insert(out_input->edges.end(), tmp_edges.begin(), tmp_edges.begin() + static_cast<ptrdiff_t>(wpos));
            }
        }

        const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + ai_rva::kGalObjBpCntOffset);
        if (bcnt > 0) {
            has_portal[static_cast<size_t>(u)] = 1u;
            const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + ai_rva::kGalObjBpDataOffset);
            if (bdata && bp_pool) {
                for (int32_t bi = 0; bi < bcnt; ++bi) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, bdata[bi], ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(bp + ai_rva::kBypassConnCntOffset);
                    const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + ai_rva::kBypassConnDataOffset);
                    if (ccnt > 0 && cdata) {
                        for (int32_t ci = 0; ci < ccnt; ++ci) {
                            const uint8_t* dbp = lookup_pool_entity(bp_pool, cdata[ci], ai_rva::kBypassHandleOffset, null_bp);
                            if (!dbp) continue;
                            const uint32_t dsh = *reinterpret_cast<const uint32_t*>(dbp + ai_rva::kBypassSystemOffset);
                            const uint32_t dsi = dsh & 0x00FFFFFFu;
                            if (dsi < static_cast<uint32_t>(n)) {
                                has_portal[dsi] = 1u;
                            }
                        }
                    }
                }
            }
        }
    }
    out_input->row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out_input->edges.size());
    out_input->is_symmetric = true;

    for (int32_t u = 0; u < n; ++u) {
        if (has_portal[static_cast<size_t>(u)]) {
            out_input->global_portal_sys.push_back(u);
        }
    }
    return true;
}

static GalaxyHyperlaneGraph* get_or_build_active_graph() {
    const uint64_t cur_epoch   = g_ai.topology_epoch.load(std::memory_order_acquire);
    const auto*    dm_base     = reinterpret_cast<const uint8_t*>(g_ai.exe_base + ai_rva::kGlobalDistMatrix);
    const void*    cur_dm_data = *reinterpret_cast<const void* const*>(dm_base + 0x08u);
    const int32_t  cur_dm_size = *reinterpret_cast<const int32_t*>(dm_base + 0x14u);
    const int64_t  cur_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseCostPtr);
    const int64_t  cur_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseSpeedPtr);

    GalaxyHyperlaneGraph* g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->topology_tag == cur_epoch &&
        g->dist_mat_data == cur_dm_data &&
        g->dist_mat_size == cur_dm_size &&
        g->base_cost_global == cur_bcost &&
        g->base_speed_global == cur_bspeed) {
        return g;
    }

    AcquireSRWLockExclusive(&g_ai.graph_build_lock);
    const uint64_t locked_epoch   = g_ai.topology_epoch.load(std::memory_order_acquire);
    const void*    locked_dm_data = *reinterpret_cast<const void* const*>(dm_base + 0x08u);
    const int32_t  locked_dm_size = *reinterpret_cast<const int32_t*>(dm_base + 0x14u);
    const int64_t  locked_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseCostPtr);
    const int64_t  locked_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseSpeedPtr);

    g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->topology_tag == locked_epoch &&
        g->dist_mat_data == locked_dm_data &&
        g->dist_mat_size == locked_dm_size &&
        g->base_cost_global == locked_bcost &&
        g->base_speed_global == locked_bspeed) {
        ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
        return g;
    }

    const int64_t t0 = read_qpc_i64();
    AiHyperlaneGraphInput input{};
    int64_t extracted_cost  = 0;
    int64_t extracted_speed = 0;
    if (!extract_stellaris_hyperlane_input(g_ai.exe_base, &extracted_cost, &extracted_speed, &input)) {
        ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
        return nullptr;
    }

    auto* fresh = new GalaxyHyperlaneGraph();
    fresh->epoch             = g_next_graph_uid.fetch_add(1u, std::memory_order_relaxed);
    fresh->topology_tag      = locked_epoch;
    fresh->dist_mat_data     = locked_dm_data;
    fresh->dist_mat_size     = locked_dm_size;
    fresh->base_cost_global  = extracted_cost;
    fresh->base_speed_global = extracted_speed;

    if (!build_galaxy_hyperlane_graph(input, 1u, fresh)) {
        delete fresh;
        ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
        return nullptr;
    }

    const int64_t t1 = read_qpc_i64();
    GalaxyHyperlaneGraph* prev = g_ai.active_graph.exchange(fresh, std::memory_order_acq_rel);
    if (prev) {
        AcquireSRWLockExclusive(&g_ai.retire_lock);
        g_ai.retired_graphs.push_back(prev);
        ReleaseSRWLockExclusive(&g_ai.retire_lock);
    }

    g_ai.graph_builds.fetch_add(1u, std::memory_order_relaxed);
    g_ai.graph_build_qpc_total.fetch_add(t1 - t0, std::memory_order_relaxed);
    g_ai.last_num_nodes.store(static_cast<uint32_t>(fresh->num_nodes), std::memory_order_relaxed);
    g_ai.last_num_global_portals.store(fresh->num_global_portals, std::memory_order_relaxed);

    ai_logf("OPT_V314_AI: built sparse GalaxyHyperlaneGraph epoch=%llu N=%d E=%zu G=%u (%.1f KB) in %.3f ms",
            static_cast<unsigned long long>(fresh->epoch),
            fresh->num_nodes,
            fresh->edge_to.size(),
            fresh->num_global_portals,
            static_cast<double>(fresh->memory_bytes()) / 1024.0,
            qpc_elapsed_ms(t0, t1, g_ai.qpc_freq));

    ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
    return fresh;
}

static inline bool sys_contains_bypass(const uint8_t* sys, uint32_t bp_handle) noexcept {
    const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + ai_rva::kGalObjBpCntOffset);
    if (bcnt <= 0) return false;
    const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + ai_rva::kGalObjBpDataOffset);
    if (!bdata) return false;
    for (int32_t i = 0; i < bcnt; ++i) {
        if (bdata[i] == bp_handle) return true;
    }
    return false;
}

static inline bool sorted_array_contains(const uint32_t* data, int32_t count, uint32_t val) noexcept {
    if (!data || count <= 0) return false;
    return std::binary_search(data, data + count, val);
}

static inline bool read_excluded_relay_type_id(uintptr_t exe_base, int32_t* out_type_id) noexcept {
    const uint8_t* bp_defs = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassDefinesPtr);
    if (!bp_defs) return false;
    const uint8_t* relay_type = *reinterpret_cast<const uint8_t* const*>(bp_defs + 0x70u);
    if (!relay_type) return false;
    *out_type_id = *reinterpret_cast<const int32_t*>(relay_type + ai_rva::kBpTypeIdOffset);
    return true;
}

static uint64_t compute_country_bypass_hash(
    uintptr_t       exe_base,
    uint64_t        graph_epoch,
    const uint8_t*  country,
    CountrySnapKind kind,
    int32_t         excluded_type_id)
{
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + ai_rva::kCountryUsableBpCnt);
    const uint8_t*  bp_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassPoolPtr);
    const uint8_t*  null_bp = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullBypassPtr);

    uint64_t h = 14695981039346656037ULL;
    h = fnv1a_mix_u64(h, graph_epoch);
    h = fnv1a_mix_u64(h, static_cast<uint64_t>(ub_cnt));
    h = fnv1a_mix_u64(h, static_cast<uint64_t>(kind));
    if (kind == CountrySnapKind::NoRelay) {
        h = fnv1a_mix_u64(h, static_cast<uint64_t>(static_cast<uint32_t>(excluded_type_id)));
    }

    auto hash_bp = [&](uint32_t bph) {
        h = fnv1a_mix_u64(h, bph);
        const uint8_t* bp = lookup_pool_entity(bp_pool, bph, ai_rva::kBypassHandleOffset, null_bp);
        if (!bp) return;
        const uint32_t sh   = *reinterpret_cast<const uint32_t*>(bp + ai_rva::kBypassSystemOffset);
        const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
        const int32_t  ccnt = *reinterpret_cast<const int32_t*>(bp + ai_rva::kBypassConnCntOffset);
        h = fnv1a_mix_u64(h, sh);
        h = fnv1a_mix_u64(h, static_cast<uint64_t>(ccnt));
        if (type) {
            const uint64_t tinfo =
                static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + ai_rva::kBpTypeWindupOffset)) |
                (static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + ai_rva::kBpTypeWinddownOffset)) << 32u);
            h = fnv1a_mix_u64(h, tinfo);
            h = fnv1a_mix_u64(h, static_cast<uint32_t>(*reinterpret_cast<const int32_t*>(type + ai_rva::kBpTypeIdOffset)));
            if (kind == CountrySnapKind::AlwaysBp) {
                h = fnv1a_mix_u64(h, *reinterpret_cast<const uint8_t*>(type + ai_rva::kBpTypeAlwaysFlagOff));
            }
        }
        if (ccnt > 0) {
            const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + ai_rva::kBypassConnDataOffset);
            if (cdata) {
                uint64_t cxor = 0u;
                uint64_t csum = 0u;
                for (int32_t ci = 0; ci < ccnt; ++ci) {
                    cxor ^= cdata[ci];
                    csum += cdata[ci];
                }
                h = fnv1a_mix_u64(h, cxor ^ (csum << 17u));
            }
        }
    };

    if (ub_data && ub_cnt > 0) {
        for (int32_t i = 0; i < ub_cnt; ++i) {
            hash_bp(ub_data[i]);
        }
    }

    if (kind == CountrySnapKind::AlwaysBp) {
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGameStatePtr);
        if (gs) {
            const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + ai_rva::kGameStateAllBpDataOff);
            const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + ai_rva::kGameStateAllBpCntOff);
            h = fnv1a_mix_u64(h, static_cast<uint64_t>(all_cnt));
            if (all_bp && all_cnt > 0) {
                for (int32_t i = 0; i < all_cnt; ++i) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, all_bp[i], ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
                    if (type && *reinterpret_cast<const uint8_t*>(type + ai_rva::kBpTypeAlwaysFlagOff) != 0u) {
                        hash_bp(all_bp[i]);
                    }
                }
            }
        }
    }

    return h;
}

static void read_country_sorted_usable_bypasses(
    const uint8_t*         country,
    std::vector<uint32_t>* out_sorted_ub)
{
    out_sorted_ub->clear();
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + ai_rva::kCountryUsableBpCnt);
    if (!ub_data || ub_cnt <= 0) {
        return;
    }
    out_sorted_ub->assign(ub_data, ub_data + ub_cnt);
    if (!std::is_sorted(out_sorted_ub->begin(), out_sorted_ub->end())) {
        std::sort(out_sorted_ub->begin(), out_sorted_ub->end());
    }
}

static bool extract_country_bypass_edges(
    uintptr_t                          exe_base,
    const GalaxyHyperlaneGraph&        graph,
    const std::vector<uint32_t>&       sorted_ub_vec,
    CountrySnapKind                    kind,
    int32_t                            excluded_type_id,
    std::vector<AiDirectedBypassEdge>* out_edges)
{
    out_edges->clear();

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullBypassPtr);
    if (!gal_pool || !bp_pool) return false;

    const int32_t   ub_cnt    = static_cast<int32_t>(sorted_ub_vec.size());
    const uint32_t* sorted_ub = (ub_cnt > 0) ? sorted_ub_vec.data() : nullptr;
    if (ub_cnt <= 0 && kind != CountrySnapKind::AlwaysBp) {
        return true;
    }

    const int32_t n = graph.num_nodes;
    out_edges->reserve(static_cast<size_t>((std::max)(ub_cnt, 16)) * 4u);
    bool ok = true;

    auto emit_from_src_bp = [&](uint32_t src_bph, bool force_always) {
        const uint8_t* src_bp = lookup_pool_entity(bp_pool, src_bph, ai_rva::kBypassHandleOffset, null_bp);
        if (!src_bp) return;

        if (kind == CountrySnapKind::NoRelay) {
            const uint8_t* src_type = *reinterpret_cast<const uint8_t* const*>(src_bp + ai_rva::kBypassTypePtrOffset);
            if (!src_type) { ok = false; return; }
            if (*reinterpret_cast<const int32_t*>(src_type + ai_rva::kBpTypeIdOffset) == excluded_type_id) {
                return;
            }
        }

        const uint32_t src_sys_h = *reinterpret_cast<const uint32_t*>(src_bp + ai_rva::kBypassSystemOffset);
        const uint32_t src_idx   = src_sys_h & 0x00FFFFFFu;
        if (src_idx >= static_cast<uint32_t>(n)) return;
        const uint8_t* src_sys = lookup_pool_entity(gal_pool, src_sys_h, ai_rva::kGalObjHandleOffset, null_gal);
        if (!src_sys || !sys_contains_bypass(src_sys, src_bph)) return;

        const int32_t   ccnt  = *reinterpret_cast<const int32_t*>(src_bp + ai_rva::kBypassConnCntOffset);
        const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(src_bp + ai_rva::kBypassConnDataOffset);
        if (ccnt <= 0 || !cdata) return;

        for (int32_t ci = 0; ci < ccnt; ++ci) {
            const uint32_t dst_bph = cdata[ci];
            if (!force_always && !sorted_array_contains(sorted_ub, ub_cnt, dst_bph)) {
                continue;
            }
            const uint8_t* dst_bp = lookup_pool_entity(bp_pool, dst_bph, ai_rva::kBypassHandleOffset, null_bp);
            if (!dst_bp) continue;

            const uint8_t* dst_type = *reinterpret_cast<const uint8_t* const*>(dst_bp + ai_rva::kBypassTypePtrOffset);
            if (kind == CountrySnapKind::NoRelay) {
                if (!dst_type) { ok = false; return; }
                if (*reinterpret_cast<const int32_t*>(dst_type + ai_rva::kBpTypeIdOffset) == excluded_type_id) {
                    continue;
                }
            }

            const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + ai_rva::kBypassSystemOffset);
            const uint32_t dst_idx   = dst_sys_h & 0x00FFFFFFu;
            if (dst_idx >= static_cast<uint32_t>(n) || dst_idx == src_idx) continue;
            const uint8_t* dst_sys = lookup_pool_entity(gal_pool, dst_sys_h, ai_rva::kGalObjHandleOffset, null_gal);
            if (!dst_sys) continue;

            int64_t w_cost = ai_rva::kFixedOne;
            if (dst_type) {
                const int32_t windup   = *reinterpret_cast<const int32_t*>(dst_type + ai_rva::kBpTypeWindupOffset);
                const int32_t winddown = *reinterpret_cast<const int32_t*>(dst_type + ai_rva::kBpTypeWinddownOffset);
                w_cost = ai_calc_bypass_travel_cost(windup, winddown);
            }
            out_edges->push_back({ static_cast<int32_t>(src_idx), static_cast<int32_t>(dst_idx), w_cost });
        }
    };

    if (kind != CountrySnapKind::AlwaysBp) {
        for (int32_t i = 0; i < ub_cnt && ok; ++i) {
            emit_from_src_bp(sorted_ub[i], false);
        }
    } else {
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGameStatePtr);
        if (!gs) return false;
        const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + ai_rva::kGameStateAllBpDataOff);
        const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + ai_rva::kGameStateAllBpCntOff);
        if (!all_bp || all_cnt <= 0) return true;
        for (int32_t i = 0; i < all_cnt && ok; ++i) {
            const uint32_t bph = all_bp[i];
            const uint8_t* bp  = lookup_pool_entity(bp_pool, bph, ai_rva::kBypassHandleOffset, null_bp);
            if (!bp) continue;
            const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
            const bool is_always = (type != nullptr) &&
                                   (*reinterpret_cast<const uint8_t*>(type + ai_rva::kBpTypeAlwaysFlagOff) != 0u);
            if (is_always) {
                emit_from_src_bp(bph, true);
            } else if (sorted_array_contains(sorted_ub, ub_cnt, bph)) {
                emit_from_src_bp(bph, false);
            }
        }
    }

    return ok;
}

static const CountryBypassSnapshot* get_or_build_country_snapshot(
    const GalaxyHyperlaneGraph& graph,
    const uint8_t*              country,
    CountrySnapKind             kind)
{
    const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
    if (cid >= kMaxCountrySlots) return nullptr;

    int32_t excluded_type_id = -1;
    if (kind == CountrySnapKind::NoRelay && !read_excluded_relay_type_id(g_ai.exe_base, &excluded_type_id)) {
        return nullptr;
    }

    CountryPortalSlot& slot = g_ai.country_slots[cid];
    auto* atomic_ptr = &slot.snap_standard;
    auto* slot_tgen  = &slot.tick_gen_std;
    if (kind == CountrySnapKind::NoRelay) {
        atomic_ptr = &slot.snap_no_relay;
        slot_tgen  = &slot.tick_gen_norelay;
    } else if (kind == CountrySnapKind::AlwaysBp) {
        atomic_ptr = &slot.snap_always_bp;
        slot_tgen  = &slot.tick_gen_always;
    }

    uint64_t ai_window_epoch = 0u;
    const bool in_ai = query_in_parallel_ai(&ai_window_epoch);
    const uint64_t cur_tgen = in_ai
        ? (((ai_window_epoch + 1ULL) ^ (g_ai.ai_tick_gen.load(std::memory_order_acquire) << 40u)) | 1ULL)
        : 0u;

    // 1. Ultra-fast path inside UpdateAI (per-country tick_gen -> 0 locks, 0 hashing, ~1 ns!)
    const CountryBypassSnapshot* cur = atomic_ptr->load(std::memory_order_acquire);
    if (cur && cur->graph_epoch == graph.epoch && in_ai &&
        slot_tgen->load(std::memory_order_relaxed) == cur_tgen) {
        return cur;
    }

    // 2. Validate bypass hash (once per country per UpdateAI tick, or per call outside UpdateAI)
    const uint64_t bhash = compute_country_bypass_hash(g_ai.exe_base, graph.epoch, country, kind, excluded_type_id);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            slot_tgen->store(cur_tgen, std::memory_order_relaxed);
        }
        return cur;
    }

    // 3. Slow path: acquire per-country SRWLock, check cross-country shared snapshot pool, or build CSR
    AcquireSRWLockExclusive(&slot.lock);
    cur = atomic_ptr->load(std::memory_order_acquire);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            slot_tgen->store(cur_tgen, std::memory_order_relaxed);
        }
        ReleaseSRWLockExclusive(&slot.lock);
        return cur;
    }

    std::vector<uint32_t> sorted_ub;
    read_country_sorted_usable_bypasses(country, &sorted_ub);

    std::shared_ptr<const CountryBypassSnapshot> chosen;
    bool dedup_hit = false;

    AcquireSRWLockExclusive(&g_ai.shared_snap_lock);
    if (g_ai.shared_pool_epoch != graph.epoch) {
        if (!g_ai.shared_snap_pool.empty()) {
            AcquireSRWLockExclusive(&g_ai.retire_lock);
            for (auto& old_e : g_ai.shared_snap_pool) {
                if (old_e.snap) {
                    g_ai.retired_country_snaps.push_back(std::move(old_e.snap));
                }
            }
            ReleaseSRWLockExclusive(&g_ai.retire_lock);
            g_ai.shared_snap_pool.clear();
        }
        g_ai.shared_pool_epoch = graph.epoch;
    } else {
        for (const auto& entry : g_ai.shared_snap_pool) {
            if (entry.bypass_hash == bhash &&
                entry.kind == kind &&
                entry.excluded_type_id == excluded_type_id &&
                entry.graph_epoch == graph.epoch &&
                entry.sorted_ub == sorted_ub) {
                chosen    = entry.snap;
                dedup_hit = true;
                break;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_ai.shared_snap_lock);

    if (dedup_hit && chosen) {
        g_ai.country_snap_dedup_hits.fetch_add(1u, std::memory_order_relaxed);
    } else {
        auto fresh_mut = std::make_shared<CountryBypassSnapshot>();
        std::vector<AiDirectedBypassEdge> edges;
        const bool build_weighted = (kind == CountrySnapKind::Standard);

        if (!extract_country_bypass_edges(g_ai.exe_base, graph, sorted_ub, kind, excluded_type_id, &edges) ||
            !build_country_bypass_snapshot(graph, edges, build_weighted, fresh_mut.get()))
        {
            // Cache immutable negative sentinel so slot.lock is NEVER re-entered on fallback!
            fresh_mut->snap_uid    = g_next_snap_uid.fetch_add(1u, std::memory_order_relaxed);
            fresh_mut->graph_epoch = graph.epoch;
            fresh_mut->bypass_hash = bhash;
            fresh_mut->num_nodes   = graph.num_nodes;
            fresh_mut->unsupported = true;
            fresh_mut->has_time    = false;
            g_ai.country_snap_unsupported.fetch_add(1u, std::memory_order_relaxed);
            chosen = std::move(fresh_mut);
        } else {
            fresh_mut->bypass_hash = bhash;
            g_ai.country_matrix_builds.fetch_add(1u, std::memory_order_relaxed);

            AcquireSRWLockExclusive(&g_ai.shared_snap_lock);
            if (g_ai.shared_pool_epoch == graph.epoch) {
                bool raced_existing = false;
                for (const auto& entry : g_ai.shared_snap_pool) {
                    if (entry.bypass_hash == bhash &&
                        entry.kind == kind &&
                        entry.excluded_type_id == excluded_type_id &&
                        entry.graph_epoch == graph.epoch &&
                        entry.sorted_ub == sorted_ub) {
                        chosen         = entry.snap;
                        raced_existing = true;
                        break;
                    }
                }
                if (!raced_existing) {
                    chosen = std::move(fresh_mut);
                    g_ai.shared_snap_pool.push_back({
                        graph.epoch,
                        bhash,
                        kind,
                        excluded_type_id,
                        std::move(sorted_ub),
                        chosen
                    });
                }
            } else {
                chosen = std::move(fresh_mut);
            }
            ReleaseSRWLockExclusive(&g_ai.shared_snap_lock);
        }
    }

    auto* owned_ptr = &slot.owned_standard;
    if (kind == CountrySnapKind::NoRelay)       owned_ptr = &slot.owned_no_relay;
    else if (kind == CountrySnapKind::AlwaysBp) owned_ptr = &slot.owned_always_bp;

    std::shared_ptr<const CountryBypassSnapshot> prev_owned = std::move(*owned_ptr);
    *owned_ptr = chosen;

    const CountryBypassSnapshot* raw_chosen = chosen.get();
    atomic_ptr->store(raw_chosen, std::memory_order_release);
    if (in_ai) {
        slot_tgen->store(cur_tgen, std::memory_order_relaxed);
    }

    if (prev_owned) {
        AcquireSRWLockExclusive(&g_ai.retire_lock);
        g_ai.retired_country_snaps.push_back(std::move(prev_owned));
        ReleaseSRWLockExclusive(&g_ai.retire_lock);
    }

    ReleaseSRWLockExclusive(&slot.lock);
    return raw_chosen;
}

static void gc_retired_snapshots_single_threaded() {
    AcquireSRWLockExclusive(&g_ai.retire_lock);
    const bool had_any = !g_ai.retired_graphs.empty() || !g_ai.retired_country_snaps.empty();
    if (had_any) {
        g_ai.tls_cache_gen.fetch_add(1u, std::memory_order_acq_rel);
        for (GalaxyHyperlaneGraph* p : g_ai.retired_graphs) delete p;
        g_ai.retired_graphs.clear();
        g_ai.retired_country_snaps.clear();
    }
    ReleaseSRWLockExclusive(&g_ai.retire_lock);
}

enum class BypassQueryMode : uint8_t {
    Weighted   = 0, // 0x0057a5b0
    Hops       = 1, // 0x0057a9c0
    NoRelayHop = 2, // 0x0057add0
    AlwaysBp   = 3  // 0x0057b1e0
};

static AiDistResult* handle_bypass_dist_query(
    BypassQueryMode mode,
    GetBypassDistFn orig_fn,
    void*           country_v,
    AiDistResult*   out,
    void*           src_v,
    void*           dst_v)
{
    if (!country_v || !out || !src_v || !dst_v) {
        return orig_fn(country_v, out, src_v, dst_v);
    }

    const auto* country = static_cast<const uint8_t*>(country_v);
    AiThreadCache* tc = get_or_alloc_ai_tls();

    // Exact vanilla guard (0x0057a5e0 / 0x0057a9f0 / 0x0057ae00 / 0x0057b210):
    // If country->usable_bypasses.size == 0, immediately return {-100000, 0xFFFF}!
    if (*reinterpret_cast<const int32_t*>(country + ai_rva::kCountryUsableBpCnt) == 0) {
        out->dist = ai_rva::kUnreachableDist;
        out->hops = ai_rva::kUnreachableHops;
        if (tc) ++tc->queries_zero_bypasses;
        return out;
    }

    const GalaxyHyperlaneGraph* graph = get_or_build_active_graph();
    if (!graph) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, out, src_v, dst_v);
    }

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + ai_rva::kNullGalacticObjectPtr);

    int32_t src_idx = -1;
    int32_t dst_idx = -1;
    if (!is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(src_v), graph->num_nodes, &src_idx) ||
        !is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(dst_v), graph->num_nodes, &dst_idx)) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, out, src_v, dst_v);
    }

    if (src_idx == dst_idx) {
        out->dist = 0LL;
        out->hops = 0u;
        if (tc) {
            if (mode == BypassQueryMode::Weighted)        ++tc->queries_weighted_fast;
            else if (mode == BypassQueryMode::Hops)       ++tc->queries_hops_fast;
            else if (mode == BypassQueryMode::NoRelayHop) ++tc->queries_norelay_fast;
            else                                          ++tc->queries_alwaysbp_fast;
        }
        return out;
    }

    CountrySnapKind snap_kind = CountrySnapKind::Standard;
    if (mode == BypassQueryMode::NoRelayHop)    snap_kind = CountrySnapKind::NoRelay;
    else if (mode == BypassQueryMode::AlwaysBp) snap_kind = CountrySnapKind::AlwaysBp;

    const CountryBypassSnapshot* snap = get_or_build_country_snapshot(*graph, country, snap_kind);
    if (!snap || snap->unsupported) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, out, src_v, dst_v);
    }

    const uint64_t tgen = g_ai.tls_cache_gen.load(std::memory_order_acquire);
    AiDistResult fast_res{};
    if (mode == BypassQueryMode::Weighted) {
        fast_res = query_portal_weighted(*graph, *snap, src_idx, dst_idx, tc, tgen);
        if (tc) ++tc->queries_weighted_fast;
    } else {
        fast_res = query_portal_hops(*graph, *snap, src_idx, dst_idx, tc, tgen);
        if (tc) {
            if (mode == BypassQueryMode::Hops)            ++tc->queries_hops_fast;
            else if (mode == BypassQueryMode::NoRelayHop) ++tc->queries_norelay_fast;
            else                                          ++tc->queries_alwaysbp_fast;
        }
    }

    // Optional live shadow verification against vanilla orig_fn (MTS_AI_VERIFY)
    if (g_ai.verify_limit > 0u) {
        const uint64_t slot_n = g_ai.verify_checked.load(std::memory_order_relaxed);
        if (slot_n < g_ai.verify_limit) {
            const uint64_t claimed = g_ai.verify_checked.fetch_add(1u, std::memory_order_relaxed);
            if (claimed < g_ai.verify_limit) {
                AiDistResult van_res{};
                orig_fn(country_v, &van_res, src_v, dst_v);
                if (fast_res.dist != van_res.dist || fast_res.hops != van_res.hops) {
                    g_ai.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                    const uint32_t log_id = g_ai.verify_logged.fetch_add(1u, std::memory_order_relaxed);
                    if (log_id < 16u) {
                        const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
                        ai_logf("OPT_V314_AI VERIFY MISMATCH #%u mode=%u cid=%u src=%d dst=%d k=%u fast=(%lld,%u) van=(%lld,%u)",
                                log_id + 1u,
                                static_cast<unsigned>(mode),
                                cid,
                                src_idx,
                                dst_idx,
                                snap->k,
                                static_cast<long long>(fast_res.dist),
                                static_cast<unsigned>(fast_res.hops),
                                static_cast<long long>(van_res.dist),
                                static_cast<unsigned>(van_res.hops));
                    }
                }
            } else {
                g_ai.verify_checked.fetch_sub(1u, std::memory_order_relaxed);
            }
        }
    }

    out->dist = fast_res.dist;
    out->hops = fast_res.hops;
    return out;
}

static AiDistResult* __fastcall detour_get_bypass_dist_weighted(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::Weighted, g_ai.orig_dist_weighted, country, out, src, dst);
}

static AiDistResult* __fastcall detour_get_bypass_dist_hops(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::Hops, g_ai.orig_dist_hops, country, out, src, dst);
}

static AiDistResult* __fastcall detour_get_bypass_dist_norelay(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::NoRelayHop, g_ai.orig_dist_norelay, country, out, src, dst);
}

static AiDistResult* __fastcall detour_get_bypass_dist_alwaysbp(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::AlwaysBp, g_ai.orig_dist_alwaysbp, country, out, src, dst);
}

static void __fastcall detour_compute_nearest_bypass(void* a1, void* a2, void* a3) {
    g_ai.topology_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_ai.orig_nearest_bypass(a1, a2, a3);
}

// ============================================================================
// Stage 3B: LPT Empire Scheduling & /GA Slot-0 TLS Opinion Cache Propagation
// ============================================================================

static uint64_t compute_ai_country_weight(uintptr_t exe_base, const void* ai_country_v) {
    if (!ai_country_v) return 0u;
    const auto*    ai_c     = static_cast<const uint8_t*>(ai_country_v);
    const uint32_t c_handle = *reinterpret_cast<const uint32_t*>(ai_c + ai_rva::kAiCountryHandleOffset);
    const uint8_t* c_pool   = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kCountryPoolPtr);
    const uint8_t* null_c   = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullCountryPtr);
    const uint8_t* c        = lookup_pool_entity(c_pool, c_handle, ai_rva::kCountryHandleOffset, null_c);
    if (!c) return 0u;

    int32_t systems  = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountrySystemsCntOff);
    int32_t wars     = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryWarsCntOffset);
    int32_t fleets   = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryFleetsCntOff);
    int32_t bypasses = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryUsableBpCnt);

    if (systems < 0 || systems > 100000)   systems  = 0;
    if (wars < 0 || wars > 10000)          wars     = 0;
    if (fleets < 0 || fleets > 200000)     fleets   = 0;
    if (bypasses < 0 || bypasses > 100000) bypasses = 0;

    uint64_t w = static_cast<uint64_t>(systems) * 4ULL + static_cast<uint64_t>(fleets) * 4ULL;
    if (wars > 0) {
        w += 128ULL + static_cast<uint64_t>(fleets) * 4ULL;
    }
    if (bypasses > 0) {
        w += 32ULL;
    }
    return w;
}

static bool prepare_lpt_sorted_buffer(void** orig_arr, int32_t count) {
    if (!orig_arr || count < 2 || count > kMaxLptCountries) return false;

    uint64_t weights_stack[512];
    int32_t  order_stack[512];
    std::vector<uint64_t> weights_vec;
    std::vector<int32_t>  order_vec;
    uint64_t* weights = weights_stack;
    int32_t*  order   = order_stack;
    if (count > 512) {
        weights_vec.resize(static_cast<size_t>(count));
        order_vec.resize(static_cast<size_t>(count));
        weights = weights_vec.data();
        order   = order_vec.data();
    }

    for (int32_t i = 0; i < count; ++i) {
        weights[i] = compute_ai_country_weight(g_ai.exe_base, orig_arr[i]);
    }
    compute_lpt_order(weights, count, order);
    for (int32_t i = 0; i < count; ++i) {
        g_ai.lpt_sorted_buf[i] = orig_arr[order[i]];
    }
    g_ai.lpt_sorted_ptr = g_ai.lpt_sorted_buf;
    g_ai.lpt_dispatches.fetch_add(1u, std::memory_order_relaxed);
    g_ai.lpt_countries_sorted.fetch_add(static_cast<uint64_t>(count), std::memory_order_relaxed);
    return true;
}

static void __fastcall detour_ai_parallel_tptn(
    void*          rcx,
    int32_t        edx,
    uint8_t        is_serial_r8,
    void**         arr_ptr_r9,
    void*          arg5_sp28,
    const int32_t* p_begin_sp30,
    const int32_t* p_end_sp38,
    const int32_t* p_mode_sp40)
{
    const uint32_t prev_depth = g_ai.in_update_ai.fetch_add(1u, std::memory_order_acq_rel);
    uint64_t tick_epoch = 0;
    if (prev_depth == 0u) {
        gc_retired_snapshots_single_threaded();
        tick_epoch = g_ai.ai_tick_gen.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    }

    // Only LPT-sort when running in parallel (!is_serial_r8); serial mode logs loop index to debug tracker!
    if (prev_depth == 0u && g_ai.lpt_on && is_serial_r8 == 0u &&
        arr_ptr_r9 && *arr_ptr_r9 && p_begin_sp30 && p_end_sp38)
    {
        const int32_t begin = *p_begin_sp30;
        const int32_t end   = *p_end_sp38;
        if (begin == 0 && prepare_lpt_sorted_buffer(static_cast<void**>(*arr_ptr_r9), end)) {
            g_ai.last_lpt_ai_epoch = tick_epoch;
            g_ai.orig_ai_tptn(rcx, edx, is_serial_r8, &g_ai.lpt_sorted_ptr,
                              arg5_sp28, p_begin_sp30, p_end_sp38, p_mode_sp40);
            g_ai.in_update_ai.fetch_sub(1u, std::memory_order_acq_rel);
            return;
        }
    }

    g_ai.orig_ai_tptn(rcx, edx, is_serial_r8, arr_ptr_r9,
                      arg5_sp28, p_begin_sp30, p_end_sp38, p_mode_sp40);
    g_ai.in_update_ai.fetch_sub(1u, std::memory_order_acq_rel);
}

static void** __fastcall detour_ai_parallel_tpt1(
    void**         out_task_rcx,
    const int32_t* range_rdx,
    void**         arr_ptr_r8)
{
    // If called via detour_ai_parallel_tptn -> 0x0091aea0 -> 0x0091b270, in_update_ai > 0
    // and arr_ptr_r8 already points to &g_ai.lpt_sorted_ptr!
    if (g_ai.in_update_ai.load(std::memory_order_acquire) == 0u) {
        gc_retired_snapshots_single_threaded();
        const uint64_t tick_epoch = g_ai.ai_tick_gen.fetch_add(1u, std::memory_order_acq_rel) + 1u;

        if (g_ai.lpt_on && range_rdx && arr_ptr_r8 && *arr_ptr_r8 && arr_ptr_r8 != &g_ai.lpt_sorted_ptr) {
            const int32_t begin = range_rdx[0];
            const int32_t end   = range_rdx[1];
            if (begin == 0 && g_ai.last_lpt_ai_epoch != tick_epoch &&
                prepare_lpt_sorted_buffer(static_cast<void**>(*arr_ptr_r8), end))
            {
                g_ai.last_lpt_ai_epoch = tick_epoch;
                // Safe: 0x0091b270 copies *(&g_ai.lpt_sorted_ptr) = g_ai.lpt_sorted_buf into [task+0],
                // and g_ai.lpt_sorted_buf persists across WaitTask (0x017743f0)!
                return g_ai.orig_ai_tpt1(out_task_rcx, range_rdx, &g_ai.lpt_sorted_ptr);
            }
        }
    }
    return g_ai.orig_ai_tpt1(out_task_rcx, range_rdx, arr_ptr_r8);
}

static void __fastcall detour_diplo_parallel_chunk(void* ctx, void* range) {
    AiThreadCache* tc = get_or_alloc_ai_tls();
    if (tc) ++tc->diplo_chunks_total;

    void* global_cache = *reinterpret_cast<void* const volatile*>(g_ai.exe_base + ai_rva::kGlobalAiOpinionCache);
    if (!global_cache) {
        g_ai.orig_diplo_chunk(ctx, range);
        return;
    }

    // v3.14 uses MSVC /GA direct slot-0 PE TLS (504B template, AddressOfIndex @ 0x02aefd20 == 0):
    const uint32_t exe_tls_idx = *reinterpret_cast<const uint32_t*>(g_ai.exe_base + ai_rva::kExeTlsIndex);
    const auto*    tls_array   = reinterpret_cast<const uintptr_t*>(__readgsqword(0x58));
    if (!tls_array) {
        g_ai.orig_diplo_chunk(ctx, range);
        return;
    }
    const uintptr_t tls_block = tls_array[exe_tls_idx];
    if (!tls_block) {
        g_ai.orig_diplo_chunk(ctx, range);
        return;
    }

    auto* init_flags = reinterpret_cast<uint32_t*>(tls_block + ai_rva::kTlsOpinionInitFlag);
    auto* use_global = reinterpret_cast<uint8_t*>(tls_block + ai_rva::kTlsOpinionUseGlobal);

    if ((*init_flags & 1u) == 0u) {
        *use_global = 0u;
        *init_flags |= 1u;
    }

    const uint8_t prev = *use_global;
    if (prev == 0u) {
        *use_global = 1u;
        if (tc) ++tc->diplo_tls_propagated;
        g_ai.orig_diplo_chunk(ctx, range);
        *use_global = prev;
    } else {
        g_ai.orig_diplo_chunk(ctx, range);
    }
}

// ============================================================================
// Stage 4 S4A2b: 4-Arg CBypass::CanCountryUse Epoch Cache (0x0044b110)
// ============================================================================

inline uint8_t bypass_can_use_mode3_cached(
    const void*          bp,
    const void*          country,
    UnifiedAiThreadSlot* slot,
    bool                 in_ai,
    uint64_t             ai_epoch) noexcept
{
    S4AiThreadStats* const ts = slot ? &slot->s4_stats : &g_ai.s4_overflow_stats;
    ++ts->bypass_canuse_calls;

    if (in_ai && slot != nullptr && bp != nullptr && country != nullptr) {
        const uint32_t bp_idx = (*reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(bp) + ai_rva::kBypassHandleOffset)) & 0x00FFFFFFu;
        if (bp_idx < kBypassCacheCap) {
            S4AiBypassCache& bc = slot->bypass_cache;
            if (bc.ai_epoch != ai_epoch || bc.country != country || bc.gen == 0u) {
                bc.ai_epoch = ai_epoch;
                bc.country  = country;
                if (++bc.gen == 0u) {
                    std::memset(bc.slot_gen, 0, sizeof(bc.slot_gen));
                    bc.gen = 1u;
                }
            }
            if (bc.slot_gen[bp_idx] == bc.gen) {
                ++ts->bypass_canuse_hits;
                const uint8_t cached = bc.slot_val[bp_idx];
                if (should_s4_verify_sample(slot)) {
                    const uint8_t van = g_ai.orig_bypass_can_use(bp, country, 3, nullptr);
                    ++ts->verify_checks;
                    if ((cached != 0u) != (van != 0u)) {
                        ++ts->verify_mismatches;
                        if (g_ai.s4_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                            ai_logf("OPT_V314_AI S4 VERIFY MISMATCH [S4A2b BypassCanUse]: bp_idx=%u fast=%u van=%u",
                                    bp_idx, cached, van);
                        }
                    }
                }
                return cached;
            }
            const uint8_t val = g_ai.orig_bypass_can_use(bp, country, 3, nullptr) != 0u ? 1u : 0u;
            bc.slot_gen[bp_idx] = bc.gen;
            bc.slot_val[bp_idx] = val;
            return val;
        }
    }
    return g_ai.orig_bypass_can_use(bp, country, 3, nullptr);
}

static uint8_t __fastcall detour_bypass_can_country_use(
    const void* bp,
    const void* country,
    int32_t     mode_r8,
    void*       out_reason_r9)
{
    // Cache ONLY mode_r8 == 3 && out_reason_r9 == nullptr during active UpdateAI!
    if (mode_r8 != 3 || out_reason_r9 != nullptr) {
        return g_ai.orig_bypass_can_use(bp, country, mode_r8, out_reason_r9);
    }
    UnifiedAiThreadSlot* slot = nullptr;
    get_s4_thread_stats(&slot);
    uint64_t ai_epoch = 0;
    const bool in_ai = query_in_parallel_ai(&ai_epoch);
    if (!in_ai) {
        return g_ai.orig_bypass_can_use(bp, country, 3, nullptr);
    }
    return bypass_can_use_mode3_cached(bp, country, slot, true, ai_epoch);
}

// ============================================================================
// Stage 4 S4A2a: Resumable Dijkstra for AiFindSafePath (0x00936ab0)
// ============================================================================

inline uint8_t safepath_get_node_state(S4AiSafePathScratch* sc, int32_t v) noexcept {
    return (sc->node_gen[v] == sc->cur_node_gen) ? sc->state[v] : 0u;
}

inline bool bp_has_active_type_flag(const uint8_t* bp) noexcept {
    if (!bp) return false;
    const uint8_t* bp_type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
    return bp_type != nullptr && (*reinterpret_cast<const uint8_t*>(bp_type + ai_rva::kBpTypeActiveFlagOff) != 0u);
}

inline void safepath_relax_edge(
    S4AiSafePathScratch* sc,
    S4AiMinHeap&         heap,
    int32_t              u_idx,
    int32_t              v_idx,
    void*                sys_v,
    int64_t              edge_cost,
    int32_t              is_bypass) noexcept
{
    S4AiPathNode32* const node_u = &sc->nodes[u_idx];
    S4AiPathNode32* const node_v = &sc->nodes[v_idx];
    const int64_t         cand_g = node_u->g_cost + edge_cost;
    const uint32_t        cand_h = node_u->hops + 1u;

    const uint8_t st = safepath_get_node_state(sc, v_idx);
    if (st == 1u) {
        if (cand_g < node_v->g_cost || (cand_g == node_v->g_cost && cand_h < node_v->hops)) {
            node_v->parent    = node_u;
            node_v->g_cost    = cand_g;
            node_v->is_bypass = is_bypass;
            node_v->hops      = cand_h;
            heap.decrease_key(v_idx, cand_g);
        }
    } else if (st == 0u) {
        sc->node_gen[v_idx] = sc->cur_node_gen;
        sc->state[v_idx]    = 1u;
        node_v->sys_ptr     = sys_v;
        node_v->parent      = node_u;
        node_v->g_cost      = cand_g;
        node_v->is_bypass   = is_bypass;
        node_v->hops        = cand_h;
        heap.push(v_idx, cand_g);
    }
}

void safepath_expand_node(
    S4AiSafePathScratch* sc,
    S4AiMinHeap&         heap,
    int32_t              u_idx,
    int32_t              num_sys,
    const uint8_t*       gal_pool,
    const uint8_t*       null_gal,
    const uint8_t*       bp_pool,
    const uint8_t*       null_bp,
    const void*          ctx,
    const void*          country,
    UnifiedAiThreadSlot* slot,
    bool                 in_ai,
    uint64_t             ai_epoch) noexcept
{
    const auto* const sys_u = static_cast<const uint8_t*>(sc->nodes[u_idx].sys_ptr);
    const int32_t        hcnt  = *reinterpret_cast<const int32_t*>(sys_u + ai_rva::kGalObjHyperCntOffset);
    const uint8_t* const hdata = *reinterpret_cast<const uint8_t* const*>(sys_u + ai_rva::kGalObjHyperDataOffset);

    auto eval_pass = [&](int32_t v_idx, const uint8_t* sys_v) noexcept -> uint8_t {
        if (sc->pass_gen[v_idx] == sc->cur_pass_gen) {
            return sc->pass_val[v_idx];
        }
        const int32_t r  = g_ai.fn_ai_safe_pass_pred(sys_v, ctx);
        const uint8_t rv = (r == 2) ? 2u : ((r == 1) ? 1u : 0u);
        sc->pass_gen[v_idx] = sc->cur_pass_gen;
        sc->pass_val[v_idx] = rv;
        return rv;
    };

    auto eval_enter = [&](int32_t v_idx, const uint8_t* sys_v) noexcept -> uint8_t {
        if (sc->enter_gen[v_idx] == sc->cur_enter_gen) {
            return sc->enter_val[v_idx];
        }
        const uint8_t r = g_ai.fn_country_can_enter(country, sys_v) != 0u ? 1u : 0u;
        sc->enter_gen[v_idx] = sc->cur_enter_gen;
        sc->enter_val[v_idx] = r;
        return r;
    };

    auto eval_hcost = [&](int32_t v_idx, const uint8_t* sys_v, int32_t edge_idx) noexcept -> int64_t {
        if (sc->cost_gen[v_idx] == sc->cur_cost_gen) {
            return sc->cost_val[v_idx];
        }
        int64_t c = 0;
        g_ai.fn_ai_safe_edge_cost(&c, sys_u, sys_v, edge_idx, ctx);
        sc->cost_gen[v_idx] = sc->cur_cost_gen;
        sc->cost_val[v_idx] = c;
        return c;
    };

    // 1. Hyperlane edges
    for (int32_t e = 0; e < hcnt; ++e) {
        const uint32_t h = *reinterpret_cast<const uint32_t*>(
            hdata + static_cast<size_t>(e) * ai_rva::kHyperlaneStride + ai_rva::kHyperlaneTargetOffset);
        const int16_t v_s16 = static_cast<int16_t>(h & 0xFFFFu);
        if (v_s16 < 0 || static_cast<int32_t>(v_s16) >= num_sys) continue;
        const int32_t v = static_cast<int32_t>(v_s16);
        if (safepath_get_node_state(sc, v) >= 2u) continue;

        const uint8_t* const sys_v = resolve_pool_obj<ai_rva::kGalObjHandleOffset>(gal_pool, null_gal, h);
        if (sys_v == sys_u) continue;
        if (eval_enter(v, sys_v) == 0u) continue;

        const uint8_t pv = eval_pass(v, sys_v);
        if (pv == 2u) {
            sc->node_gen[v] = sc->cur_node_gen;
            sc->state[v]    = 3u;
            continue;
        }
        if (pv != 0u) continue;

        const int64_t cost = eval_hcost(v, sys_v, e);
        safepath_relax_edge(sc, heap, u_idx, v, const_cast<uint8_t*>(sys_v), cost, 0);
    }

    // 2. Bypass edges (matches 0x00937194..0x009371f8: checks bp_type[+0x4ec] != 0 before 0x0044b110!)
    const int32_t bp_cnt = *reinterpret_cast<const int32_t*>(sys_u + ai_rva::kGalObjBpCntOffset);
    if (bp_cnt > 0) {
        const uint32_t* const bp_handles = *reinterpret_cast<const uint32_t* const*>(sys_u + ai_rva::kGalObjBpDataOffset);
        for (int32_t bi = 0; bi < bp_cnt; ++bi) {
            const uint8_t* const src_bp = resolve_pool_obj<ai_rva::kBypassHandleOffset>(bp_pool, null_bp, bp_handles[bi]);
            if (!bp_has_active_type_flag(src_bp)) continue;
            if (bypass_can_use_mode3_cached(src_bp, country, slot, in_ai, ai_epoch) == 0u) continue;

            const int32_t conn_cnt = *reinterpret_cast<const int32_t*>(src_bp + ai_rva::kBypassConnCntOffset);
            if (conn_cnt <= 0) continue;
            const uint32_t* const conn_handles = *reinterpret_cast<const uint32_t* const*>(src_bp + ai_rva::kBypassConnDataOffset);
            for (int32_t ci = 0; ci < conn_cnt; ++ci) {
                const uint8_t* const dst_bp = resolve_pool_obj<ai_rva::kBypassHandleOffset>(bp_pool, null_bp, conn_handles[ci]);
                if (!bp_has_active_type_flag(dst_bp)) continue;
                if (bypass_can_use_mode3_cached(dst_bp, country, slot, in_ai, ai_epoch) == 0u) continue;

                const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + ai_rva::kBypassSystemOffset);
                const int16_t v_s16 = static_cast<int16_t>(dst_sys_h & 0xFFFFu);
                if (v_s16 < 0 || static_cast<int32_t>(v_s16) >= num_sys) continue;
                const int32_t v = static_cast<int32_t>(v_s16);
                if (safepath_get_node_state(sc, v) >= 2u) continue;

                const uint8_t* const sys_v = resolve_pool_obj<ai_rva::kGalObjHandleOffset>(gal_pool, null_gal, dst_sys_h);
                if (sys_v == sys_u) continue;

                const uint8_t pv = eval_pass(v, sys_v);
                if (pv == 2u) {
                    sc->node_gen[v] = sc->cur_node_gen;
                    sc->state[v]    = 3u;
                    continue;
                }
                if (pv != 0u) continue;

                safepath_relax_edge(sc, heap, u_idx, v, const_cast<uint8_t*>(sys_v), 0LL, 1);
            }
        }
    }
}

static int64_t* __fastcall detour_ai_find_safe_path(
    int64_t*    out_cost,
    void*       src_sys,
    void*       dst_sys,
    void*       out_path,
    const void* ctx)
{
    UnifiedAiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_s4_thread_stats(&slot);
    ++ts->safepath_calls;

    const uint8_t* const gs       = read_global_ptr(ai_rva::kGameStatePtr);
    const uint8_t* const gal_pool = read_global_ptr(ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* const null_gal = read_global_ptr(ai_rva::kNullGalacticObjectPtr);
    const uint8_t* const bp_pool  = read_global_ptr(ai_rva::kBypassPoolPtr);
    const uint8_t* const null_bp  = read_global_ptr(ai_rva::kNullBypassPtr);

    if (!out_cost || !src_sys || !dst_sys || !out_path || !ctx || !gal_pool || !gs) {
        ++ts->safepath_fallbacks;
        return g_ai.orig_ai_find_safe_path(out_cost, src_sys, dst_sys, out_path, ctx);
    }

    // Exact match to 0x00936ae5: r15 = *(int32_t*)(gs + 0x544)
    const int32_t num_sys = *reinterpret_cast<const int32_t*>(gs + ai_rva::kGameStateSystemsCntOff);
    if (num_sys <= 0 || num_sys > kMaxPathNodes) {
        ++ts->safepath_fallbacks;
        return g_ai.orig_ai_find_safe_path(out_cost, src_sys, dst_sys, out_path, ctx);
    }

    const uint32_t src_h   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(src_sys) + ai_rva::kGalObjHandleOffset);
    const int32_t  src_idx = static_cast<int32_t>(src_h & 0x00FFFFFFu);
    if (src_idx >= num_sys) {
        *out_cost = ai_rva::kUnreachableDist;
        return out_cost;
    }
    const int16_t src_s16 = static_cast<int16_t>(src_h & 0xFFFFu);
    if (src_s16 < 0 || static_cast<int32_t>(src_s16) != src_idx) {
        ++ts->safepath_fallbacks;
        return g_ai.orig_ai_find_safe_path(out_cost, src_sys, dst_sys, out_path, ctx);
    }

    S4AiSafePathScratch* const sc = ensure_safepath_scratch(slot);
    if (!sc) {
        ++ts->safepath_fallbacks;
        return g_ai.orig_ai_find_safe_path(out_cost, src_sys, dst_sys, out_path, ctx);
    }

    const auto* const ctx_b   = static_cast<const uint8_t*>(ctx);
    const void* const country = *reinterpret_cast<void* const*>(ctx_b + 0x00);
    const int64_t     power   = *reinterpret_cast<const int64_t*>(ctx_b + 0x08);
    const int32_t     cloak   = *reinterpret_cast<const int32_t*>(ctx_b + 0x10);

    uint64_t ai_epoch = 0;
    const bool in_ai = query_in_parallel_ai(&ai_epoch);

    const uint32_t dst_h   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(dst_sys) + ai_rva::kGalObjHandleOffset);
    const int32_t  dst_idx = static_cast<int32_t>(dst_h & 0x00FFFFFFu);
    const bool     dst_idx_valid = (dst_idx >= 0 && dst_idx < num_sys &&
                                    static_cast<int32_t>(static_cast<int16_t>(dst_h & 0xFFFFu)) == dst_idx);

    if (!in_ai || sc->pass_epoch != ai_epoch || sc->pass_country != country ||
        sc->pass_power != power || sc->pass_cloak != cloak || sc->cur_pass_gen == 0u)
    {
        sc->pass_epoch   = in_ai ? ai_epoch : 0u;
        sc->pass_country = country;
        sc->pass_power   = power;
        sc->pass_cloak   = cloak;
        if (++sc->cur_pass_gen == 0u) {
            std::memset(sc->pass_gen, 0, sizeof(sc->pass_gen));
            sc->cur_pass_gen = 1u;
        }
    }
    if (!in_ai || sc->enter_epoch != ai_epoch || sc->enter_country != country || sc->cur_enter_gen == 0u) {
        sc->enter_epoch   = in_ai ? ai_epoch : 0u;
        sc->enter_country = country;
        if (++sc->cur_enter_gen == 0u) {
            std::memset(sc->enter_gen, 0, sizeof(sc->enter_gen));
            sc->cur_enter_gen = 1u;
        }
    }
    if (!in_ai || sc->cost_epoch != ai_epoch || sc->cost_country != country || sc->cur_cost_gen == 0u) {
        sc->cost_epoch   = in_ai ? ai_epoch : 0u;
        sc->cost_country = country;
        if (++sc->cur_cost_gen == 0u) {
            std::memset(sc->cost_gen, 0, sizeof(sc->cost_gen));
            sc->cur_cost_gen = 1u;
        }
    }

    const bool can_resume =
        in_ai && sc->resumable_valid &&
        sc->res_epoch   == ai_epoch &&
        sc->res_num_sys == num_sys &&
        sc->res_src_idx == src_idx &&
        sc->res_src_sys == src_sys &&
        sc->res_country == country &&
        sc->res_power   == power &&
        sc->res_cloak   == cloak;

    int32_t found_idx = -1;
    if (can_resume) {
        const uint8_t dst_st = dst_idx_valid ? safepath_get_node_state(sc, dst_idx) : 0u;
        if (dst_st == 2u && sc->nodes[dst_idx].sys_ptr == dst_sys) {
            ++ts->safepath_cache_hits;
            found_idx = dst_idx;
        } else if (dst_st == 3u || sc->exhausted) {
            ++ts->safepath_cache_hits;
            found_idx = -1;
        } else {
            ++ts->safepath_resumed;
            S4AiMinHeap heap{ sc->heap_buf, sc->heap_pos, sc->heap_size, kMaxPathNodes };
            if (sc->paused_node >= 0) {
                const int32_t p = sc->paused_node;
                sc->paused_node = -1;
                safepath_expand_node(sc, heap, p, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                     ctx, country, slot, in_ai, ai_epoch);
            }
            while (heap.size > 0) {
                const int32_t u = heap.pop_min();
                sc->state[u] = 2u;
                if (sc->nodes[u].sys_ptr == dst_sys) {
                    sc->paused_node = u;
                    found_idx       = u;
                    break;
                }
                safepath_expand_node(sc, heap, u, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                     ctx, country, slot, in_ai, ai_epoch);
            }
            sc->heap_size = heap.size;
            if (found_idx < 0) sc->exhausted = true;
        }
    } else {
        ++ts->safepath_fresh;
        if (++sc->cur_node_gen == 0u) {
            std::memset(sc->node_gen, 0, sizeof(sc->node_gen));
            sc->cur_node_gen = 1u;
        }
        sc->resumable_valid = in_ai;
        sc->exhausted       = false;
        sc->res_epoch       = ai_epoch;
        sc->res_num_sys     = num_sys;
        sc->res_src_idx     = src_idx;
        sc->res_src_sys     = src_sys;
        sc->res_country     = country;
        sc->res_power       = power;
        sc->res_cloak       = cloak;
        sc->paused_node     = -1;

        sc->node_gen[src_idx] = sc->cur_node_gen;
        sc->state[src_idx]    = 1u;
        sc->nodes[src_idx]    = { src_sys, nullptr, 0LL, 0, 0u };

        S4AiMinHeap heap{ sc->heap_buf, sc->heap_pos, 0, kMaxPathNodes };
        heap.push(src_idx, 0LL);

        while (heap.size > 0) {
            const int32_t u = heap.pop_min();
            sc->state[u] = 2u;
            if (sc->nodes[u].sys_ptr == dst_sys) {
                sc->paused_node = u;
                found_idx       = u;
                break;
            }
            safepath_expand_node(sc, heap, u, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                 ctx, country, slot, in_ai, ai_epoch);
        }
        sc->heap_size = heap.size;
        if (found_idx < 0) sc->exhausted = true;
    }

    const int64_t fast_cost = (found_idx >= 0) ? sc->nodes[found_idx].g_cost : ai_rva::kUnreachableDist;

    if (should_s4_verify_sample(slot)) {
        std::vector<void*> fast_path;
        if (found_idx >= 0) {
            for (const S4AiPathNode32* cur = &sc->nodes[found_idx]; cur != nullptr; cur = cur->parent) {
                fast_path.push_back(cur->sys_ptr);
            }
        }
        const int32_t orig_sz = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(out_path) + 0x14);
        int64_t van_cost = 0;
        g_ai.orig_ai_find_safe_path(&van_cost, src_sys, dst_sys, out_path, ctx);
        const int32_t new_sz  = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(out_path) + 0x14);
        void* const* arr_data = *reinterpret_cast<void* const* const*>(static_cast<const uint8_t*>(out_path) + 0x08);

        bool match = (fast_cost == van_cost) && (static_cast<size_t>(new_sz - orig_sz) == fast_path.size());
        if (match && arr_data != nullptr) {
            for (size_t i = 0; i < fast_path.size(); ++i) {
                if (arr_data[orig_sz + static_cast<int32_t>(i)] != fast_path[i]) {
                    match = false;
                    break;
                }
            }
        }
        ++ts->verify_checks;
        if (!match) {
            ++ts->verify_mismatches;
            if (g_ai.s4_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                ai_logf("OPT_V314_AI S4 VERIFY MISMATCH [S4A2a SafePath]: fast_cost=%lld van_cost=%lld fast_len=%zu van_len=%d resume=%d",
                        static_cast<long long>(fast_cost), static_cast<long long>(van_cost),
                        fast_path.size(), new_sz - orig_sz, can_resume ? 1 : 0);
            }
        }
        *out_cost = van_cost;
        return out_cost;
    }

    if (found_idx >= 0) {
        for (const S4AiPathNode32* cur = &sc->nodes[found_idx]; cur != nullptr; cur = cur->parent) {
            void* sys_val = cur->sys_ptr;
            const int32_t cur_sz = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(out_path) + 0x14);
            g_ai.fn_pdx_ptr_arr_insert(out_path, cur_sz, &sys_val);
        }
    }
    *out_cost = fast_cost;
    return out_cost;
}

// ============================================================================
// Stage 4 S4A3: Generation-Stamped & Resumable Fleet Pathfinding
//               (0x00b77f10 Std, 0x00b78b20 Alt)
// ============================================================================

inline uint8_t fleetpath_get_node_state(S4AiFleetPathScratch* sc, int32_t v) noexcept {
    return (sc->node_gen[v] == sc->cur_node_gen) ? sc->state[v] : 0u;
}

inline bool country_can_use_bypass_fleet(
    const uint8_t*       country,
    const uint8_t*       bp,
    UnifiedAiThreadSlot* slot,
    bool                 in_ai,
    uint64_t             ai_epoch) noexcept
{
    if (!country || !bp) return false;
    // Exact match to v3.14 0x0056a000..0x0056a07f:
    const auto* vt = *reinterpret_cast<void* const* const*>(bp);
    const auto fn_valid = reinterpret_cast<uint8_t (__fastcall*)(const void*)>(vt[1]);
    if (fn_valid(bp) == 0u) return false;

    const uint32_t bp_idx   = (*reinterpret_cast<const uint32_t*>(bp + ai_rva::kBypassHandleOffset)) & 0x00FFFFFFu;
    const uint32_t cache_sz = *reinterpret_cast<const uint32_t*>(country + ai_rva::kCountryBpCacheCntOff);
    if (bp_idx < cache_sz) {
        const uint8_t* cache_arr = *reinterpret_cast<const uint8_t* const*>(country + ai_rva::kCountryBpCacheDataOff);
        return cache_arr[bp_idx] != 0u;
    }
    if (!bp_has_active_type_flag(bp)) return false;
    return bypass_can_use_mode3_cached(bp, country, slot, in_ai, ai_epoch) != 0u;
}

inline int64_t calc_fleet_bypass_edge_cost(
    const uint8_t* dst_bp,
    const uint8_t* sys_v,
    const uint8_t* ctx_b,
    const uint8_t* sb_pool,
    const uint8_t* null_sb) noexcept
{
    // Exact match to v3.14 bypass cost + 0x00b7daf4..0x00b7db82 (24B ctx: country@+0x00, cloak@+0x10, flags@+0x14):
    const uint8_t* const bp_type = *reinterpret_cast<const uint8_t* const*>(dst_bp + ai_rva::kBypassTypePtrOffset);
    int64_t cost = ai_rva::kFixedOne;
    if (bp_type != nullptr) {
        const int32_t wu = *reinterpret_cast<const int32_t*>(bp_type + ai_rva::kBpTypeWindupOffset);
        const int32_t wd = *reinterpret_cast<const int32_t*>(bp_type + ai_rva::kBpTypeWinddownOffset);
        cost = (static_cast<int64_t>(wu + wd) + 1LL) * ai_rva::kFixedOne;
    }

    const uint32_t ctx_flags = *reinterpret_cast<const uint32_t*>(ctx_b + 0x14);
    if (((ctx_flags >> 2) & 1u) == 0u) {
        const void*   country     = *reinterpret_cast<void* const*>(ctx_b + 0x00);
        const int32_t cloak_field = *reinterpret_cast<const int32_t*>(ctx_b + 0x10);
        if (g_ai.fn_country_hazard_check(country, sys_v, cloak_field) != 0u) {
            cost += cost; // 0x00b7db16: add rbx, rbx
        }
    }

    // 0x00b7db20..0x00b7db7a: starbase cost bonus (+0x9d8 on sys_v, handle@+0x10, valid_iface@+0x08)
    const uint32_t sb_h = *reinterpret_cast<const uint32_t*>(sys_v + ai_rva::kGalObjStarbaseHandleOff);
    const uint8_t* const sb = resolve_pool_obj<ai_rva::kStarbaseHandleOff>(sb_pool, null_sb, sb_h);
    if (sb != nullptr) {
        const uint8_t* const iface = sb + ai_rva::kStarbaseValidIfaceOff;
        const auto* const vt = *reinterpret_cast<void* const* const*>(iface);
        const auto fn_valid = reinterpret_cast<uint8_t (__fastcall*)(const void*)>(vt[1]);
        if (fn_valid(iface) != 0u) {
            cost += *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kFleetStarbaseCostGlobal);
        }
    }
    return cost;
}

inline void fleetpath_relax_edge(
    S4AiFleetPathScratch* sc,
    S4AiMinHeap&          heap,
    int32_t               u_idx,
    int32_t               v_idx,
    void*                 sys_v,
    int64_t               edge_cost,
    int32_t               is_bypass) noexcept
{
    S4AiPathNode32* const node_u = &sc->nodes[u_idx];
    S4AiPathNode32* const node_v = &sc->nodes[v_idx];
    const int64_t         cand_g = node_u->g_cost + edge_cost;
    const uint32_t        cand_h = node_u->hops + 1u;

    const uint8_t st = fleetpath_get_node_state(sc, v_idx);
    if (st == 1u) {
        if (cand_g < node_v->g_cost || (cand_g == node_v->g_cost && cand_h < node_v->hops)) {
            node_v->parent    = node_u;
            node_v->g_cost    = cand_g;
            node_v->is_bypass = is_bypass;
            node_v->hops      = cand_h;
            heap.decrease_key(v_idx, cand_g);
        }
    } else if (st == 0u) {
        sc->node_gen[v_idx] = sc->cur_node_gen;
        sc->state[v_idx]    = 1u;
        node_v->sys_ptr     = sys_v;
        node_v->parent      = node_u;
        node_v->g_cost      = cand_g;
        node_v->is_bypass   = is_bypass;
        node_v->hops        = cand_h;
        heap.push(v_idx, cand_g);
    }
}

void fleetpath_expand_node(
    S4AiFleetPathScratch* sc,
    S4AiMinHeap&          heap,
    int32_t               u_idx,
    int32_t               num_sys,
    const uint8_t*        gal_pool,
    const uint8_t*        null_gal,
    const uint8_t*        bp_pool,
    const uint8_t*        null_bp,
    const uint8_t*        sb_pool,
    const uint8_t*        null_sb,
    const void*           ctx,
    const void*           extra,
    FleetPassPredFn       pass_pred,
    UnifiedAiThreadSlot*  slot,
    bool                  in_ai,
    uint64_t              ai_epoch) noexcept
{
    const auto* const sys_u   = static_cast<const uint8_t*>(sc->nodes[u_idx].sys_ptr);
    const auto* const ctx_b   = static_cast<const uint8_t*>(ctx);
    const auto* const country = *reinterpret_cast<const uint8_t* const*>(ctx_b + 0x00);
    const bool hyperlanes_on  = (((*reinterpret_cast<const uint32_t*>(ctx_b + 0x14)) >> 3) & 1u) != 0u;

    auto eval_pass = [&](int32_t v_idx, const uint8_t* sys_v) noexcept -> uint8_t {
        if (sc->pass_gen[v_idx] == sc->cur_pass_gen) {
            return sc->pass_val[v_idx];
        }
        const int32_t r  = pass_pred(sys_v, ctx, extra);
        const uint8_t rv = (r == 2) ? 2u : ((r == 1) ? 1u : 0u);
        sc->pass_gen[v_idx] = sc->cur_pass_gen;
        sc->pass_val[v_idx] = rv;
        return rv;
    };

    if (hyperlanes_on) {
        const int32_t        hcnt  = *reinterpret_cast<const int32_t*>(sys_u + ai_rva::kGalObjHyperCntOffset);
        const uint8_t* const hdata = *reinterpret_cast<const uint8_t* const*>(sys_u + ai_rva::kGalObjHyperDataOffset);
        for (int32_t e = 0; e < hcnt; ++e) {
            const uint32_t h = *reinterpret_cast<const uint32_t*>(
                hdata + static_cast<size_t>(e) * ai_rva::kHyperlaneStride + ai_rva::kHyperlaneTargetOffset);
            const int16_t v_s16 = static_cast<int16_t>(h & 0xFFFFu);
            if (v_s16 < 0 || static_cast<int32_t>(v_s16) >= num_sys) continue;
            const int32_t v = static_cast<int32_t>(v_s16);
            if (fleetpath_get_node_state(sc, v) >= 2u) continue;

            const uint8_t* const sys_v = resolve_pool_obj<ai_rva::kGalObjHandleOffset>(gal_pool, null_gal, h);
            if (sys_v == sys_u) continue;
            if (g_ai.fn_fleet_hyper_allow(sys_u, sys_v, ctx) == 0u) continue;

            const uint8_t pv = eval_pass(v, sys_v);
            if (pv == 2u) {
                sc->node_gen[v] = sc->cur_node_gen;
                sc->state[v]    = 3u;
                continue;
            }
            if (pv != 0u) continue;

            int64_t cost = 0;
            g_ai.fn_fleet_edge_cost(&cost, sys_u, sys_v, e, ctx);
            fleetpath_relax_edge(sc, heap, u_idx, v, const_cast<uint8_t*>(sys_v), cost, 0);
        }
    }

    const int32_t bp_cnt = *reinterpret_cast<const int32_t*>(sys_u + ai_rva::kGalObjBpCntOffset);
    if (bp_cnt > 0) {
        const uint32_t* const bp_handles = *reinterpret_cast<const uint32_t* const*>(sys_u + ai_rva::kGalObjBpDataOffset);
        for (int32_t bi = 0; bi < bp_cnt; ++bi) {
            const uint8_t* const src_bp = resolve_pool_obj<ai_rva::kBypassHandleOffset>(bp_pool, null_bp, bp_handles[bi]);
            if (!country_can_use_bypass_fleet(country, src_bp, slot, in_ai, ai_epoch)) continue;

            const int32_t conn_cnt = *reinterpret_cast<const int32_t*>(src_bp + ai_rva::kBypassConnCntOffset);
            if (conn_cnt <= 0) continue;
            const uint32_t* const conn_handles = *reinterpret_cast<const uint32_t* const*>(src_bp + ai_rva::kBypassConnDataOffset);
            for (int32_t ci = 0; ci < conn_cnt; ++ci) {
                const uint8_t* const dst_bp = resolve_pool_obj<ai_rva::kBypassHandleOffset>(bp_pool, null_bp, conn_handles[ci]);
                if (!country_can_use_bypass_fleet(country, dst_bp, slot, in_ai, ai_epoch)) continue;

                const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + ai_rva::kBypassSystemOffset);
                const int16_t v_s16 = static_cast<int16_t>(dst_sys_h & 0xFFFFu);
                if (v_s16 < 0 || static_cast<int32_t>(v_s16) >= num_sys) continue;
                const int32_t v = static_cast<int32_t>(v_s16);
                if (fleetpath_get_node_state(sc, v) >= 2u) continue;

                const uint8_t* const sys_v = resolve_pool_obj<ai_rva::kGalObjHandleOffset>(gal_pool, null_gal, dst_sys_h);
                if (sys_v == sys_u) continue;

                const uint8_t pv = eval_pass(v, sys_v);
                if (pv == 2u) {
                    sc->node_gen[v] = sc->cur_node_gen;
                    sc->state[v]    = 3u;
                    continue;
                }
                if (pv != 0u) continue;

                const int64_t cost = calc_fleet_bypass_edge_cost(dst_bp, sys_v, ctx_b, sb_pool, null_sb);
                fleetpath_relax_edge(sc, heap, u_idx, v, const_cast<uint8_t*>(sys_v), cost, 1);
            }
        }
    }
}

template <uint8_t kVariant>
int64_t* fleet_find_path_impl(
    int64_t*    out_cost,
    void*       src_sys,
    void*       dst_sys,
    void*       out_list,
    const void* ctx,
    const void* extra)
{
    const FleetFindPathFn orig_fn   = (kVariant == 0u) ? g_ai.orig_fleet_path_std : g_ai.orig_fleet_path_alt;
    const FleetPassPredFn pass_pred = (kVariant == 0u) ? g_ai.fn_fleet_pass_std   : g_ai.fn_fleet_pass_alt;

    UnifiedAiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_s4_thread_stats(&slot);
    ++ts->fleetpath_calls;

    const uint8_t* const gs       = read_global_ptr(ai_rva::kGameStatePtr);
    const uint8_t* const gal_pool = read_global_ptr(ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* const null_gal = read_global_ptr(ai_rva::kNullGalacticObjectPtr);
    const uint8_t* const bp_pool  = read_global_ptr(ai_rva::kBypassPoolPtr);
    const uint8_t* const null_bp  = read_global_ptr(ai_rva::kNullBypassPtr);
    const uint8_t* const sb_pool  = read_global_ptr(ai_rva::kStarbasePoolPtr);
    const uint8_t* const null_sb  = read_global_ptr(ai_rva::kNullStarbasePtr);

    if (!out_cost || !src_sys || !dst_sys || !out_list || !ctx || !extra || !gal_pool || !gs) {
        ++ts->fleetpath_fallbacks;
        return orig_fn(out_cost, src_sys, dst_sys, out_list, ctx, extra);
    }

    const int32_t num_sys = *reinterpret_cast<const int32_t*>(gs + ai_rva::kGameStateSystemsCntOff);
    if (num_sys <= 0 || num_sys > kMaxPathNodes) {
        ++ts->fleetpath_fallbacks;
        return orig_fn(out_cost, src_sys, dst_sys, out_list, ctx, extra);
    }

    const uint32_t src_h   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(src_sys) + ai_rva::kGalObjHandleOffset);
    const int32_t  src_idx = static_cast<int32_t>(src_h & 0x00FFFFFFu);
    if (src_idx >= num_sys) {
        *out_cost = ai_rva::kUnreachableDist;
        return out_cost;
    }
    const int16_t src_s16 = static_cast<int16_t>(src_h & 0xFFFFu);
    if (src_s16 < 0 || static_cast<int32_t>(src_s16) != src_idx) {
        ++ts->fleetpath_fallbacks;
        return orig_fn(out_cost, src_sys, dst_sys, out_list, ctx, extra);
    }

    S4AiFleetPathScratch* const sc = ensure_fleetpath_scratch(slot);
    if (!sc) {
        ++ts->fleetpath_fallbacks;
        return orig_fn(out_cost, src_sys, dst_sys, out_list, ctx, extra);
    }

    // CRITICAL v3.14 layout: ctx is 24 bytes (3 qwords), NOT 32 bytes!
    uint64_t ctx_words[3]{};
    std::memcpy(ctx_words, ctx, sizeof(ctx_words));
    const auto* const extra_b   = static_cast<const uint8_t*>(extra);
    const void* const extra_ptr = *reinterpret_cast<void* const*>(extra_b + 0x00);
    const uint32_t    extra_u32 = *reinterpret_cast<const uint32_t*>(extra_b + 0x08);

    uint64_t ai_epoch = 0;
    const bool in_ai = query_in_parallel_ai(&ai_epoch);

    const uint32_t dst_h   = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(dst_sys) + ai_rva::kGalObjHandleOffset);
    const int32_t  dst_idx = static_cast<int32_t>(dst_h & 0x00FFFFFFu);
    const bool     dst_idx_valid = (dst_idx >= 0 && dst_idx < num_sys &&
                                    static_cast<int32_t>(static_cast<int16_t>(dst_h & 0xFFFFu)) == dst_idx);

    const bool can_resume =
        in_ai && sc->resumable_valid &&
        sc->res_variant      == kVariant &&
        sc->res_epoch        == ai_epoch &&
        sc->res_num_sys      == num_sys &&
        sc->res_src_idx      == src_idx &&
        sc->res_src_sys      == src_sys &&
        sc->res_ctx_words[0] == ctx_words[0] &&
        sc->res_ctx_words[1] == ctx_words[1] &&
        sc->res_ctx_words[2] == ctx_words[2] &&
        sc->res_extra_ptr    == extra_ptr &&
        sc->res_extra_u32    == extra_u32;

    int32_t found_idx = -1;
    if (can_resume) {
        const uint8_t dst_st = dst_idx_valid ? fleetpath_get_node_state(sc, dst_idx) : 0u;
        if (dst_st == 2u && sc->nodes[dst_idx].sys_ptr == dst_sys) {
            ++ts->fleetpath_cache_hits;
            found_idx = dst_idx;
        } else if (dst_st == 3u || sc->exhausted) {
            ++ts->fleetpath_cache_hits;
            found_idx = -1;
        } else {
            ++ts->fleetpath_resumed;
            S4AiMinHeap heap{ sc->heap_buf, sc->heap_pos, sc->heap_size, kMaxPathNodes };
            if (sc->paused_node >= 0) {
                const int32_t p = sc->paused_node;
                sc->paused_node = -1;
                fleetpath_expand_node(sc, heap, p, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                      sb_pool, null_sb, ctx, extra, pass_pred, slot, in_ai, ai_epoch);
            }
            while (heap.size > 0) {
                const int32_t u = heap.pop_min();
                sc->state[u] = 2u;
                if (sc->nodes[u].sys_ptr == dst_sys) {
                    sc->paused_node = u;
                    found_idx       = u;
                    break;
                }
                fleetpath_expand_node(sc, heap, u, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                      sb_pool, null_sb, ctx, extra, pass_pred, slot, in_ai, ai_epoch);
            }
            sc->heap_size = heap.size;
            if (found_idx < 0) sc->exhausted = true;
        }
    } else {
        ++ts->fleetpath_fresh;
        if (++sc->cur_node_gen == 0u) {
            std::memset(sc->node_gen, 0, sizeof(sc->node_gen));
            sc->cur_node_gen = 1u;
        }
        if (++sc->cur_pass_gen == 0u) {
            std::memset(sc->pass_gen, 0, sizeof(sc->pass_gen));
            sc->cur_pass_gen = 1u;
        }
        sc->resumable_valid = in_ai;
        sc->exhausted       = false;
        sc->res_variant     = kVariant;
        sc->res_epoch       = ai_epoch;
        sc->res_num_sys     = num_sys;
        sc->res_src_idx     = src_idx;
        sc->res_src_sys     = src_sys;
        std::memcpy(sc->res_ctx_words, ctx_words, sizeof(ctx_words));
        sc->res_extra_ptr   = extra_ptr;
        sc->res_extra_u32   = extra_u32;
        sc->paused_node     = -1;

        sc->node_gen[src_idx] = sc->cur_node_gen;
        sc->state[src_idx]    = 1u;
        sc->nodes[src_idx]    = { src_sys, nullptr, 0LL, 0, 0u };

        S4AiMinHeap heap{ sc->heap_buf, sc->heap_pos, 0, kMaxPathNodes };
        heap.push(src_idx, 0LL);

        while (heap.size > 0) {
            const int32_t u = heap.pop_min();
            sc->state[u] = 2u;
            if (sc->nodes[u].sys_ptr == dst_sys) {
                sc->paused_node = u;
                found_idx       = u;
                break;
            }
            fleetpath_expand_node(sc, heap, u, num_sys, gal_pool, null_gal, bp_pool, null_bp,
                                  sb_pool, null_sb, ctx, extra, pass_pred, slot, in_ai, ai_epoch);
        }
        sc->heap_size = heap.size;
        if (found_idx < 0) sc->exhausted = true;
    }

    const int64_t fast_cost = (found_idx >= 0) ? sc->nodes[found_idx].g_cost : ai_rva::kUnreachableDist;

    if (should_s4_verify_sample(slot)) {
        struct PathItem { uint32_t sys_h; int32_t is_bp; };
        std::vector<PathItem> fast_items;
        if (found_idx >= 0) {
            for (const S4AiPathNode32* cur = &sc->nodes[found_idx]; cur != nullptr; cur = cur->parent) {
                const uint32_t sh = cur->sys_ptr
                    ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(cur->sys_ptr) + ai_rva::kGalObjHandleOffset)
                    : 0xFFFFFFFFu;
                fast_items.push_back({ sh, cur->is_bypass });
            }
            std::reverse(fast_items.begin(), fast_items.end());
        }
        int64_t van_cost = 0;
        orig_fn(&van_cost, src_sys, dst_sys, out_list, ctx, extra);
        // CRITICAL v3.14 0x00b7d690 list layout (NO vtable): head@+0x00, tail@+0x08, count@+0x10!
        const auto* const list_b = static_cast<const uint8_t*>(out_list);
        const int32_t van_cnt = *reinterpret_cast<const int32_t*>(list_b + 0x10);
        bool match = (fast_cost == van_cost) && (static_cast<size_t>(van_cnt) == fast_items.size());
        if (match) {
            const uint8_t* node = *reinterpret_cast<const uint8_t* const*>(list_b + 0x00);
            for (size_t i = 0; i < fast_items.size(); ++i) {
                if (!node) { match = false; break; }
                const uint32_t vh = *reinterpret_cast<const uint32_t*>(node + 0x00);
                const int32_t  vb = *reinterpret_cast<const int32_t*>(node + 0x04);
                if (vh != fast_items[i].sys_h || vb != fast_items[i].is_bp) {
                    match = false;
                    break;
                }
                node = *reinterpret_cast<const uint8_t* const*>(node + 0x10);
            }
        }
        ++ts->verify_checks;
        if (!match) {
            ++ts->verify_mismatches;
            if (g_ai.s4_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                ai_logf("OPT_V314_AI S4 VERIFY MISMATCH [S4A3 FleetPath v%u]: fast_cost=%lld van_cost=%lld fast_len=%zu van_len=%d",
                        static_cast<unsigned>(kVariant),
                        static_cast<long long>(fast_cost), static_cast<long long>(van_cost),
                        fast_items.size(), van_cnt);
            }
        }
        *out_cost = van_cost;
        return out_cost;
    }

    if (found_idx >= 0) {
        const int64_t* const emitted_cost = g_ai.fn_fleet_emit_list(&sc->nodes[found_idx], nullptr, out_list);
        *out_cost = *emitted_cost;
    } else {
        *out_cost = ai_rva::kUnreachableDist;
    }
    return out_cost;
}

static int64_t* __fastcall detour_fleet_path_std(
    int64_t* out_cost, void* src_sys, void* dst_sys, void* out_list, const void* ctx, const void* extra)
{
    return fleet_find_path_impl<0u>(out_cost, src_sys, dst_sys, out_list, ctx, extra);
}

static int64_t* __fastcall detour_fleet_path_alt(
    int64_t* out_cost, void* src_sys, void* dst_sys, void* out_list, const void* ctx, const void* extra)
{
    return fleet_find_path_impl<1u>(out_cost, src_sys, dst_sys, out_list, ctx, extra);
}

// ============================================================================
// Stage 4 S4A6: 990-Vtable CTrigger Iterative AST Devirtualizer
//               (0x001ea540, 0x001ec450, 0x0158de30, 0x0158e5c0, 0x0158ed80)
// ============================================================================

inline uint32_t trig_vt_hash(uintptr_t vt) noexcept {
    return static_cast<uint32_t>(((vt >> 3) * 11400714819323198485ULL) >> 52) & kTrigTableMask;
}

inline const TrigVtableEntry* trig_vt_lookup(uintptr_t vt) noexcept {
    uint32_t idx = trig_vt_hash(vt);
    for (uint32_t p = 0u; p < 32u; ++p) {
        const TrigVtableEntry& e = g_ai.trig_table[idx];
        if (e.vtable == vt) return &e;
        if (e.vtable == 0u) return nullptr;
        idx = (idx + 1u) & kTrigTableMask;
    }
    return nullptr;
}

bool trig_vt_insert(uintptr_t vt, uint64_t mask, TriggerEvalFn eval_fn, uint8_t kind) noexcept {
    uint32_t idx = trig_vt_hash(vt);
    for (uint32_t p = 0u; p < 32u; ++p) {
        TrigVtableEntry& e = g_ai.trig_table[idx];
        if (e.vtable == vt) return false;
        if (e.vtable == 0u) {
            e.vtable  = vt;
            e.mask    = mask;
            e.eval_fn = eval_fn;
            e.kind    = kind;
            return true;
        }
        idx = (idx + 1u) & kTrigTableMask;
    }
    return false;
}

void build_trigger_vtable_index(uintptr_t exe_base) noexcept {
    std::memset(g_ai.trig_table, 0, sizeof(g_ai.trig_table));
    g_ai.trig_vtables_indexed  = 0;
    g_ai.trig_vtables_and      = 0;
    g_ai.trig_vtables_or       = 0;
    g_ai.trig_vtables_nor      = 0;
    g_ai.trig_vtables_nand     = 0;
    g_ai.trig_vtables_scripted = 0;
    g_ai.trig_vtables_leaf     = 0;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe_base);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(exe_base + static_cast<size_t>(dos->e_lfanew));
    if (!nt || nt->Signature != IMAGE_NT_SIGNATURE) return;

    uintptr_t text_lo  = 0, text_hi  = 0;
    uintptr_t rdata_lo = 0, rdata_hi = 0;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uintptr_t va_lo = exe_base + sec->VirtualAddress;
        const uintptr_t va_hi = va_lo + sec->Misc.VirtualSize;
        if (std::memcmp(sec->Name, ".text", 5) == 0) {
            text_lo = va_lo;
            text_hi = va_hi;
        } else if (std::memcmp(sec->Name, ".rdata", 6) == 0) {
            rdata_lo = va_lo;
            rdata_hi = va_hi;
        }
    }
    if (text_lo == 0 || rdata_lo == 0 || rdata_hi <= rdata_lo + 24u * 8u) return;

    g_ai.text_lo               = text_lo;
    g_ai.text_hi               = text_hi;
    g_ai.rdata_lo              = rdata_lo;
    g_ai.rdata_hi              = rdata_hi;
    const uintptr_t va_eval     = exe_base + ai_rva::kTriggerEvaluate;
    const uintptr_t va_chk      = exe_base + ai_rva::kTriggerCheckScope;
    const uintptr_t va_and      = exe_base + ai_rva::kAndTriggerEvalImpl;
    const uintptr_t va_or       = exe_base + ai_rva::kOrTriggerEvalImpl;
    const uintptr_t va_nor      = exe_base + ai_rva::kNorTriggerEvalImpl;
    const uintptr_t va_nand     = exe_base + ai_rva::kNandTriggerEvalImpl;
    const uintptr_t va_scripted = exe_base + ai_rva::kScriptedTriggerEvalImpl;
    g_ai.va_trigger_eval       = va_eval;
    g_ai.va_trigger_chk_scope  = va_chk;

    const auto* const qwords = reinterpret_cast<const uintptr_t*>(rdata_lo);
    const size_t total_q = (rdata_hi - rdata_lo) / sizeof(uintptr_t);
    if (total_q <= 26u) return;
    const size_t limit_q = total_q - 26u;

    for (size_t i = 0; i < limit_q; ++i) {
        if (qwords[i + 2] != va_eval) continue;
        if (qwords[i + 23] != va_chk) continue;

        const uintptr_t fn_impl = qwords[i + 3];
        if (fn_impl == va_and && qwords[i + 25] >= text_lo && qwords[i + 25] < text_hi) {
            g_ai.va_composite_check_sync = qwords[i + 25];
        }
        const uintptr_t fn_mask = qwords[i + 14];
        if (fn_impl < text_lo || fn_impl >= text_hi) continue;
        if (fn_mask < text_lo || fn_mask + 16u > text_hi) continue;

        uint64_t mask = 0;
        if (!s4_ai_decode_scope_mask_stub(reinterpret_cast<const uint8_t*>(fn_mask), 16u, &mask)) {
            continue;
        }

        uint8_t kind = kTrigKindLeaf;
        if (fn_impl == va_and)           kind = kTrigKindAnd;
        else if (fn_impl == va_or)       kind = kTrigKindOr;
        else if (fn_impl == va_nor)      kind = kTrigKindNor;
        else if (fn_impl == va_nand)     kind = kTrigKindNand;
        else if (fn_impl == va_scripted) kind = kTrigKindScripted;

        const uintptr_t vt_addr = rdata_lo + i * sizeof(uintptr_t);
        if (trig_vt_insert(vt_addr, mask, reinterpret_cast<TriggerEvalFn>(fn_impl), kind)) {
            ++g_ai.trig_vtables_indexed;
            if (kind == kTrigKindAnd)           ++g_ai.trig_vtables_and;
            else if (kind == kTrigKindOr)       ++g_ai.trig_vtables_or;
            else if (kind == kTrigKindNor)      ++g_ai.trig_vtables_nor;
            else if (kind == kTrigKindNand)     ++g_ai.trig_vtables_nand;
            else if (kind == kTrigKindScripted) ++g_ai.trig_vtables_scripted;
            else                                ++g_ai.trig_vtables_leaf;
        }
    }
}

static bool seh_probe_live_trigger_ptr_v314(
    const void* child,
    uintptr_t   rdata_lo,
    uintptr_t   rdata_hi,
    uintptr_t   text_lo,
    uintptr_t   text_hi,
    uintptr_t   va_eval,
    uintptr_t   va_chk,
    uintptr_t   va_guard_sync) noexcept
{
    const uintptr_t addr = reinterpret_cast<uintptr_t>(child);
    if (addr == 0u || (addr & 7u) != 0u) return false;
    __try {
        const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(child);
        if ((vt & 7u) != 0u) return false;
        if (rdata_lo != 0u && (vt < rdata_lo || vt + 26u * sizeof(uintptr_t) > rdata_hi)) {
            return false;
        }
        const auto* const vq = reinterpret_cast<const uintptr_t*>(vt);
        if (va_eval != 0u && va_chk != 0u && vq[2] != va_eval && vq[23] != va_chk) {
            return false;
        }
        if (text_lo != 0u) {
            if (vq[3] < text_lo || vq[3] >= text_hi) return false;
            if (vq[25] != va_guard_sync && (vq[25] < text_lo || vq[25] >= text_hi)) return false;
        }
        if (vq[3] == vq[14]) {
            uint64_t dummy_mask = 0;
            if (!s4_ai_decode_scope_mask_stub(reinterpret_cast<const uint8_t*>(vq[14]), 16u, &dummy_mask)) {
                return false;
            }
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

uint8_t __fastcall hk_composite_check_synchronized_v314(void* self) noexcept {
    if (!self) return 1u;
    using CheckSyncFn = uint8_t (__fastcall*)(void*);
    const uintptr_t self_vt = *reinterpret_cast<const uintptr_t*>(self);
    const auto fn_is_sync = reinterpret_cast<CheckSyncFn>(
        reinterpret_cast<const uintptr_t*>(self_vt)[24]); // +0xC0 IsSynchronized
    if (fn_is_sync(self) == 0u) {
        const auto orig_fn = reinterpret_cast<CheckSyncFn>(g_ai.va_composite_check_sync);
        return orig_fn ? orig_fn(self) : 0u;
    }

    auto* const tb = static_cast<uint8_t*>(self);
    int32_t cnt = *reinterpret_cast<const int32_t*>(tb + ai_rva::kTrigChildrenCntOff);
    void** const kids = *reinterpret_cast<void***>(tb + ai_rva::kTrigChildrenDataOff);
    if (cnt <= 0 || kids == nullptr) return 1u;

    const uintptr_t guard_va = reinterpret_cast<uintptr_t>(&hk_composite_check_synchronized_v314);
    int32_t write_idx = 0;
    for (int32_t i = 0; i < cnt; ++i) {
        void* const child = kids[i];
        if (!seh_probe_live_trigger_ptr_v314(
                child, g_ai.rdata_lo, g_ai.rdata_hi, g_ai.text_lo, g_ai.text_hi,
                g_ai.va_trigger_eval, g_ai.va_trigger_chk_scope, guard_va))
        {
            const uint32_t n = g_ai.uaf_children_sanitized.fetch_add(1u, std::memory_order_relaxed);
            if (n < 16u) {
                ai_logf("OPT_V314_AI: sanitized invalid/freed child CTrigger* %p at idx=%d/%d in parent=%p",
                        child, i, cnt, self);
            }
            continue;
        }
        kids[write_idx++] = child;
    }
    if (write_idx != cnt) {
        *reinterpret_cast<int32_t*>(tb + ai_rva::kTrigChildrenCntOff) = write_idx;
        cnt = write_idx;
    }

    for (int32_t i = 0; i < cnt; ++i) {
        void* const child = kids[i];
        const uintptr_t cvt = *reinterpret_cast<const uintptr_t*>(child);
        const auto fn_chk = reinterpret_cast<CheckSyncFn>(
            reinterpret_cast<const uintptr_t*>(cvt)[25]); // +0xC8 CheckSynchronized
        if (fn_chk(child) == 0u) return 0u;
    }
    return 1u;
}

void install_composite_check_sync_guard_v314() noexcept {
    g_ai.check_sync_vt_patched = 0;
    if (g_ai.rdata_lo == 0u || g_ai.va_composite_check_sync == 0u) return;

    auto* const qwords = reinterpret_cast<uintptr_t*>(g_ai.rdata_lo);
    const size_t total_q = (g_ai.rdata_hi - g_ai.rdata_lo) / sizeof(uintptr_t);
    if (total_q <= 26u) return;
    const size_t limit_q = total_q - 26u;
    const uintptr_t target_fn = g_ai.va_composite_check_sync;
    const uintptr_t guard_fn  = reinterpret_cast<uintptr_t>(&hk_composite_check_synchronized_v314);

    for (size_t i = 0; i < limit_q; ++i) {
        if (qwords[i + 2] != g_ai.va_trigger_eval && qwords[i + 23] != g_ai.va_trigger_chk_scope) {
            continue;
        }
        if (qwords[i + 25] != target_fn) continue;
        if (g_ai.check_sync_vt_patched >= 256u) break;

        uintptr_t* const slot = &qwords[i + 25];
        DWORD old_prot = 0;
        if (VirtualProtect(slot, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
            *slot = guard_fn;
            DWORD dummy = 0;
            VirtualProtect(slot, sizeof(uintptr_t), old_prot, &dummy);
            g_ai.patched_check_sync_slots[g_ai.check_sync_vt_patched++] = slot;
        }
    }
}

void uninstall_composite_check_sync_guard_v314() noexcept {
    const uintptr_t orig_fn = g_ai.va_composite_check_sync;
    if (orig_fn != 0u) {
        for (uint32_t i = 0; i < g_ai.check_sync_vt_patched; ++i) {
            uintptr_t* const slot = g_ai.patched_check_sync_slots[i];
            if (!slot) continue;
            DWORD old_prot = 0;
            if (VirtualProtect(slot, sizeof(uintptr_t), PAGE_READWRITE, &old_prot)) {
                *slot = orig_fn;
                DWORD dummy = 0;
                VirtualProtect(slot, sizeof(uintptr_t), old_prot, &dummy);
            }
            g_ai.patched_check_sync_slots[i] = nullptr;
        }
    }
    g_ai.check_sync_vt_patched = 0;
}

inline bool check_scope_valid_cached(void* scope, int8_t* scope_valid_cache) noexcept {
    if (*scope_valid_cache < 0) {
        const auto* const vt = *reinterpret_cast<void* const* const*>(scope);
        const auto fn_is_valid = reinterpret_cast<uint8_t (__fastcall*)(void*)>(vt[7]); // +0x38
        *scope_valid_cache = (fn_is_valid(scope) != 0u) ? 1 : 0;
    }
    return *scope_valid_cache != 0;
}

uint8_t eval_trigger_iterative(
    void*            root_trig,
    void*            scope,
    int8_t*          scope_valid_cache,
    S4AiThreadStats* ts,
    bool             is_direct_base_call) noexcept
{
    struct TrigFrame {
        enum : uint8_t {
            kAnd          = 0u,
            kOr           = 1u,
            kNor          = 2u,
            kNand         = 3u,
            kScriptedBool = 4u,
        };
        uint8_t      kind;
        uint8_t      expected_bool;
        int32_t      next_idx;
        int32_t      count;
        void* const* children;
    };

    TrigFrame frames[kMaxTrigStackDepth];
    int32_t   sp               = 0;
    void*     cur              = root_trig;
    bool      have_result      = false;
    bool      direct_base_call = is_direct_base_call;
    uint8_t   cur_res          = 0u;

    for (;;) {
        while (!have_result) {
            const bool is_base = direct_base_call;
            direct_base_call   = false;

            if (cur == nullptr || (reinterpret_cast<uintptr_t>(cur) & 7u) != 0u) {
                cur_res = 0u;
                have_result = true;
                break;
            }
            const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(cur);
            if ((vt & 7u) != 0u ||
                (g_ai.rdata_lo != 0u && (vt < g_ai.rdata_lo || vt + 24u * sizeof(uintptr_t) > g_ai.rdata_hi)))
            {
                cur_res = 0u;
                have_result = true;
                break;
            }
            const TrigVtableEntry* const e = trig_vt_lookup(vt);
            if (e == nullptr) {
                ++ts->trig_table_misses;
                if (is_base) {
                    // Direct non-virtual base-class call to CTrigger::Evaluate
                    // (e.g. CScopeTrigger 0x01591990 -> 0x001ea540): MUST call orig_trigger_eval!
                    cur_res = g_ai.orig_trigger_eval(cur, scope);
                } else {
                    const uintptr_t slot2 = reinterpret_cast<const uintptr_t*>(vt)[2];
                    if (slot2 == g_ai.va_trigger_eval) {
                        cur_res = g_ai.orig_trigger_eval(cur, scope);
                    } else {
                        cur_res = reinterpret_cast<TriggerEvalFn>(slot2)(cur, scope);
                    }
                }
                have_result = true;
                break;
            }

            if (e->mask != 0u) {
                const uint64_t scope_bits = *reinterpret_cast<const uint64_t*>(
                    static_cast<const uint8_t*>(scope) + ai_rva::kScopeTypeMaskOff);
                if ((scope_bits & e->mask) == 0u || !check_scope_valid_cached(scope, scope_valid_cache)) {
                    ++ts->trig_scope_fallbacks;
                    cur_res = g_ai.orig_trigger_eval(cur, scope);
                    have_result = true;
                    break;
                }
            }

            ++ts->trig_nodes_fast;

            if (e->kind == kTrigKindLeaf) {
                cur_res = e->eval_fn(cur, scope);
                have_result = true;
                break;
            }

            if (e->kind == kTrigKindAnd) {
                const auto* const tb = static_cast<const uint8_t*>(cur);
                if (tb[ai_rva::kTrigFlagByteOff] != 0u ||
                    *reinterpret_cast<void* const*>(tb + ai_rva::kTrigExtraScopeOff) != nullptr)
                {
                    cur_res = g_ai.orig_and_trigger_eval(cur, scope);
                    have_result = true;
                    break;
                }
                const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + ai_rva::kTrigChildrenCntOff);
                if (cnt <= 0) {
                    cur_res = 1u;
                    have_result = true;
                    break;
                }
                void* const* const kids = *reinterpret_cast<void* const* const*>(tb + ai_rva::kTrigChildrenDataOff);
                if (cnt == 1) {
                    cur = kids[0];
                    continue;
                }
                if (sp >= kMaxTrigStackDepth) {
                    cur_res = g_ai.orig_and_trigger_eval(cur, scope);
                    have_result = true;
                    break;
                }
                frames[sp++] = { TrigFrame::kAnd, 0u, 1, cnt, kids };
                cur = kids[0];
                continue;
            }

            if (e->kind == kTrigKindOr) {
                const auto* const tb = static_cast<const uint8_t*>(cur);
                const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + ai_rva::kTrigChildrenCntOff);
                if (cnt <= 0) {
                    cur_res = 0u;
                    have_result = true;
                    break;
                }
                void* const* const kids = *reinterpret_cast<void* const* const*>(tb + ai_rva::kTrigChildrenDataOff);
                if (cnt == 1) {
                    cur = kids[0];
                    continue;
                }
                if (sp >= kMaxTrigStackDepth) {
                    cur_res = g_ai.orig_or_trigger_eval(cur, scope);
                    have_result = true;
                    break;
                }
                frames[sp++] = { TrigFrame::kOr, 0u, 1, cnt, kids };
                cur = kids[0];
                continue;
            }

            if (e->kind == kTrigKindNor) {
                const auto* const tb = static_cast<const uint8_t*>(cur);
                const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + ai_rva::kTrigChildrenCntOff);
                if (cnt <= 0) {
                    cur_res = 1u;
                    have_result = true;
                    break;
                }
                if (sp >= kMaxTrigStackDepth) {
                    cur_res = g_ai.orig_nor_trigger_eval ? g_ai.orig_nor_trigger_eval(cur, scope) : e->eval_fn(cur, scope);
                    have_result = true;
                    break;
                }
                void* const* const kids = *reinterpret_cast<void* const* const*>(tb + ai_rva::kTrigChildrenDataOff);
                frames[sp++] = { TrigFrame::kNor, 0u, 1, cnt, kids };
                cur = kids[0];
                continue;
            }

            if (e->kind == kTrigKindNand) {
                const auto* const tb = static_cast<const uint8_t*>(cur);
                const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + ai_rva::kTrigChildrenCntOff);
                if (cnt <= 0) {
                    cur_res = 0u;
                    have_result = true;
                    break;
                }
                if (sp >= kMaxTrigStackDepth) {
                    cur_res = g_ai.orig_nand_trigger_eval ? g_ai.orig_nand_trigger_eval(cur, scope) : e->eval_fn(cur, scope);
                    have_result = true;
                    break;
                }
                void* const* const kids = *reinterpret_cast<void* const* const*>(tb + ai_rva::kTrigChildrenDataOff);
                frames[sp++] = { TrigFrame::kNand, 0u, 1, cnt, kids };
                cur = kids[0];
                continue;
            }

            // kTrigKindScripted (v3.14 0x015947c0: inner @ +0x230, expect_bool @ +0x1e8, always boolean compare!)
            const auto* const tb = static_cast<const uint8_t*>(cur);
            void* const inner = *reinterpret_cast<void* const*>(tb + ai_rva::kTrigScriptedInnerOff);
            if (inner == nullptr) {
                cur_res = 0u;
                have_result = true;
                break;
            }
            if (sp >= kMaxTrigStackDepth) {
                cur_res = e->eval_fn(cur, scope);
                have_result = true;
                break;
            }
            frames[sp++] = { TrigFrame::kScriptedBool, tb[ai_rva::kTrigScriptedExpectOff], 0, 0, nullptr };
            cur = inner;
        }

        while (have_result) {
            if (sp == 0) {
                return (cur_res != 0u) ? 1u : 0u;
            }
            TrigFrame& top = frames[sp - 1];
            if (top.kind == TrigFrame::kAnd) {
                if (cur_res == 0u) {
                    --sp;
                    cur_res = 0u;
                } else if (top.next_idx < top.count) {
                    cur = top.children[top.next_idx++];
                    have_result = false;
                } else {
                    --sp;
                    cur_res = 1u;
                }
            } else if (top.kind == TrigFrame::kOr) {
                if (cur_res != 0u) {
                    --sp;
                    cur_res = 1u;
                } else if (top.next_idx < top.count) {
                    cur = top.children[top.next_idx++];
                    have_result = false;
                } else {
                    --sp;
                    cur_res = 0u;
                }
            } else if (top.kind == TrigFrame::kNor) {
                if (cur_res != 0u) {
                    --sp;
                    cur_res = 0u;
                } else if (top.next_idx < top.count) {
                    cur = top.children[top.next_idx++];
                    have_result = false;
                } else {
                    --sp;
                    cur_res = 1u;
                }
            } else if (top.kind == TrigFrame::kNand) {
                if (cur_res == 0u) {
                    --sp;
                    cur_res = 1u;
                } else if (top.next_idx < top.count) {
                    cur = top.children[top.next_idx++];
                    have_result = false;
                } else {
                    --sp;
                    cur_res = 0u;
                }
            } else {
                const uint8_t b = (cur_res != 0u) ? 1u : 0u;
                cur_res = (b == top.expected_bool) ? 1u : 0u;
                --sp;
            }
        }
    }
}

static uint8_t __fastcall detour_trigger_evaluate(void* trig, void* scope) {
    if (*reinterpret_cast<const volatile uint8_t*>(g_ai.exe_base + ai_rva::kScriptProfilerFlag) != 0u ||
        !trig || !scope)
    {
        return g_ai.orig_trigger_eval(trig, scope);
    }

    UnifiedAiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_s4_thread_stats(&slot);
    ++ts->trig_eval_calls;

    int8_t scope_valid = -1;
    const bool do_verify = (slot != nullptr && slot->trig_verify_depth == 0u && should_s4_verify_sample(slot));
    if (do_verify) ++slot->trig_verify_depth;
    const uint8_t fast_res = eval_trigger_iterative(trig, scope, &scope_valid, ts, true);

    if (do_verify) {
        const uint8_t van_res = g_ai.orig_trigger_eval(trig, scope);
        --slot->trig_verify_depth;
        ++ts->verify_checks;
        if ((fast_res != 0u) != (van_res != 0u)) {
            ++ts->verify_mismatches;
            if (g_ai.s4_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                ai_logf("OPT_V314_AI S4 VERIFY MISMATCH [S4A6a TriggerEval]: fast=%u van=%u vt=0x%llx",
                        fast_res, van_res, static_cast<unsigned long long>(*reinterpret_cast<const uintptr_t*>(trig)));
            }
        }
        return van_res;
    }
    return fast_res;
}

static uint8_t __fastcall detour_and_trigger_eval(void* trig, void* scope) {
    if (*reinterpret_cast<const volatile uint8_t*>(g_ai.exe_base + ai_rva::kScriptProfilerFlag) != 0u ||
        !trig || !scope)
    {
        return g_ai.orig_and_trigger_eval(trig, scope);
    }

    const auto* const tb = static_cast<const uint8_t*>(trig);
    if (tb[ai_rva::kTrigFlagByteOff] != 0u ||
        *reinterpret_cast<void* const*>(tb + ai_rva::kTrigExtraScopeOff) != nullptr)
    {
        return g_ai.orig_and_trigger_eval(trig, scope);
    }

    UnifiedAiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_s4_thread_stats(&slot);
    ++ts->trig_and_calls;

    const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + ai_rva::kTrigChildrenCntOff);
    if (cnt <= 0) return 1u;

    void* const* const kids = *reinterpret_cast<void* const* const*>(tb + ai_rva::kTrigChildrenDataOff);
    int8_t scope_valid = -1;
    const bool do_verify = (slot != nullptr && slot->trig_verify_depth == 0u && should_s4_verify_sample(slot));
    if (do_verify) ++slot->trig_verify_depth;
    uint8_t fast_res = 1u;
    for (int32_t i = 0; i < cnt; ++i) {
        if (eval_trigger_iterative(kids[i], scope, &scope_valid, ts, false) == 0u) {
            fast_res = 0u;
            break;
        }
    }

    if (do_verify) {
        const uint8_t van_res = g_ai.orig_and_trigger_eval(trig, scope);
        --slot->trig_verify_depth;
        ++ts->verify_checks;
        if ((fast_res != 0u) != (van_res != 0u)) {
            ++ts->verify_mismatches;
            if (g_ai.s4_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                ai_logf("OPT_V314_AI S4 VERIFY MISMATCH [S4A6b AndTrigger]: fast=%u van=%u cnt=%d",
                        fast_res, van_res, cnt);
            }
        }
        return van_res;
    }
    return fast_res;
}

static uint8_t __fastcall detour_or_trigger_eval(void* trig, void* scope) {
    if (*reinterpret_cast<const volatile uint8_t*>(g_ai.exe_base + ai_rva::kScriptProfilerFlag) != 0u ||
        !trig || !scope)
    {
        return g_ai.orig_or_trigger_eval(trig, scope);
    }

    UnifiedAiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_s4_thread_stats(&slot);
    ++ts->trig_or_calls;

    const auto* const tb = static_cast<const uint8_t*>(trig);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + ai_rva::kTrigChildrenCntOff);
    if (cnt <= 0) return 0u;

    void* const* const kids = *reinterpret_cast<void* const* const*>(tb + ai_rva::kTrigChildrenDataOff);
    int8_t scope_valid = -1;
    const bool do_verify = (slot != nullptr && slot->trig_verify_depth == 0u && should_s4_verify_sample(slot));
    if (do_verify) ++slot->trig_verify_depth;
    uint8_t fast_res = 0u;
    for (int32_t i = 0; i < cnt; ++i) {
        if (eval_trigger_iterative(kids[i], scope, &scope_valid, ts, false) != 0u) {
            fast_res = 1u;
            break;
        }
    }

    if (do_verify) {
        const uint8_t van_res = g_ai.orig_or_trigger_eval(trig, scope);
        --slot->trig_verify_depth;
        ++ts->verify_checks;
        if ((fast_res != 0u) != (van_res != 0u)) {
            ++ts->verify_mismatches;
            if (g_ai.s4_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                ai_logf("OPT_V314_AI S4 VERIFY MISMATCH [S4A6c OrTrigger]: fast=%u van=%u cnt=%d",
                        fast_res, van_res, cnt);
            }
        }
        return van_res;
    }
    return fast_res;
}

static uint8_t __fastcall detour_nor_trigger_eval(void* trig, void* scope) {
    if (*reinterpret_cast<const volatile uint8_t*>(g_ai.exe_base + ai_rva::kScriptProfilerFlag) != 0u ||
        !trig || !scope)
    {
        return g_ai.orig_nor_trigger_eval(trig, scope);
    }

    UnifiedAiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_s4_thread_stats(&slot);
    ++ts->trig_nor_calls;

    const auto* const tb = static_cast<const uint8_t*>(trig);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + ai_rva::kTrigChildrenCntOff);
    if (cnt <= 0) return 1u;

    void* const* const kids = *reinterpret_cast<void* const* const*>(tb + ai_rva::kTrigChildrenDataOff);
    int8_t scope_valid = -1;
    const bool do_verify = (slot != nullptr && slot->trig_verify_depth == 0u && should_s4_verify_sample(slot));
    if (do_verify) ++slot->trig_verify_depth;
    uint8_t fast_res = 1u;
    for (int32_t i = 0; i < cnt; ++i) {
        if (eval_trigger_iterative(kids[i], scope, &scope_valid, ts, false) != 0u) {
            fast_res = 0u;
            break;
        }
    }

    if (do_verify) {
        const uint8_t van_res = g_ai.orig_nor_trigger_eval(trig, scope);
        --slot->trig_verify_depth;
        ++ts->verify_checks;
        if ((fast_res != 0u) != (van_res != 0u)) {
            ++ts->verify_mismatches;
            if (g_ai.s4_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                ai_logf("OPT_V314_AI S4 VERIFY MISMATCH [S4A6d NorTrigger]: fast=%u van=%u cnt=%d",
                        fast_res, van_res, cnt);
            }
        }
        return van_res;
    }
    return fast_res;
}

static uint8_t __fastcall detour_nand_trigger_eval(void* trig, void* scope) {
    if (*reinterpret_cast<const volatile uint8_t*>(g_ai.exe_base + ai_rva::kScriptProfilerFlag) != 0u ||
        !trig || !scope)
    {
        return g_ai.orig_nand_trigger_eval(trig, scope);
    }

    UnifiedAiThreadSlot* slot = nullptr;
    S4AiThreadStats* const ts = get_s4_thread_stats(&slot);
    ++ts->trig_nand_calls;

    const auto* const tb = static_cast<const uint8_t*>(trig);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(tb + ai_rva::kTrigChildrenCntOff);
    if (cnt <= 0) return 0u;

    void* const* const kids = *reinterpret_cast<void* const* const*>(tb + ai_rva::kTrigChildrenDataOff);
    int8_t scope_valid = -1;
    const bool do_verify = (slot != nullptr && slot->trig_verify_depth == 0u && should_s4_verify_sample(slot));
    if (do_verify) ++slot->trig_verify_depth;
    uint8_t fast_res = 0u;
    for (int32_t i = 0; i < cnt; ++i) {
        if (eval_trigger_iterative(kids[i], scope, &scope_valid, ts, false) == 0u) {
            fast_res = 1u;
            break;
        }
    }

    if (do_verify) {
        const uint8_t van_res = g_ai.orig_nand_trigger_eval(trig, scope);
        --slot->trig_verify_depth;
        ++ts->verify_checks;
        if ((fast_res != 0u) != (van_res != 0u)) {
            ++ts->verify_mismatches;
            if (g_ai.s4_verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                ai_logf("OPT_V314_AI S4 VERIFY MISMATCH [S4A6e NandTrigger]: fast=%u van=%u cnt=%d",
                        fast_res, van_res, cnt);
            }
        }
        return van_res;
    }
    return fast_res;
}

} // namespace

// ============================================================================
// Pure Stage 4 Exported Core Implementations & Self-Tests
// ============================================================================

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
                const int64_t  cg = nodes[u].g_cost + e.cost;
                const uint32_t ch = nodes[u].hops + 1u;
                if (st[e.to] == 1u) {
                    if (cg < nodes[e.to].g_cost || (cg == nodes[e.to].g_cost && ch < nodes[e.to].hops)) {
                        nodes[e.to].parent    = &nodes[u];
                        nodes[e.to].g_cost    = cg;
                        nodes[e.to].is_bypass = e.is_bypass ? 1 : 0;
                        nodes[e.to].hops      = ch;
                        heap.decrease_key(e.to, cg);
                    }
                } else {
                    st[e.to]    = 1u;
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
                const int32_t v       = static_cast<int32_t>(next_u32() % static_cast<uint32_t>(kN));
                const bool    is_bp   = (next_u32() % 6u) == 0u;
                const int64_t cost    = is_bp ? 0LL : static_cast<int64_t>((3u + (next_u32() % 3u)) * 25000u);
                const bool    allowed = (next_u32() % 8u) != 0u;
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
        int32_t paused    = -1;
        bool    exhausted = false;

        auto expand_res = [&](int32_t u) {
            for (const auto& e : adj[u]) {
                if (st[e.to] >= 2u || e.to == u || !e.edge_allowed) continue;
                if (impassable[e.to]) { st[e.to] = 3u; continue; }
                const int64_t  cg = nodes[u].g_cost + e.cost;
                const uint32_t ch = nodes[u].hops + 1u;
                if (st[e.to] == 1u) {
                    if (cg < nodes[e.to].g_cost || (cg == nodes[e.to].g_cost && ch < nodes[e.to].hops)) {
                        nodes[e.to].parent    = &nodes[u];
                        nodes[e.to].g_cost    = cg;
                        nodes[e.to].is_bypass = e.is_bypass ? 1 : 0;
                        nodes[e.to].hops      = ch;
                        heap.decrease_key(e.to, cg);
                    }
                } else {
                    st[e.to]    = 1u;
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

bool s4_ai_decode_scope_mask_stub(const uint8_t* code, size_t max_len, uint64_t* out_mask) noexcept {
    if (!code || !out_mask) return false;
    // Pattern 1: 33 c0 c3 / 31 c0 c3 (xor eax, eax; ret)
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

bool scan_trigger_vtables_in_pe_buffer(
    const uint8_t*            pe_file_bytes,
    size_t                    pe_file_size,
    TriggerVtableScanSummary* out_summary) noexcept
{
    if (!pe_file_bytes || !out_summary || pe_file_size < sizeof(IMAGE_DOS_HEADER)) return false;
    *out_summary = TriggerVtableScanSummary{};

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(pe_file_bytes);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
    const size_t nt_off = static_cast<size_t>(dos->e_lfanew);
    if (nt_off + sizeof(IMAGE_NT_HEADERS64) > pe_file_size) return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(pe_file_bytes + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    const uintptr_t ib = static_cast<uintptr_t>(nt->OptionalHeader.ImageBase);

    const IMAGE_SECTION_HEADER* text_sec  = nullptr;
    const IMAGE_SECTION_HEADER* rdata_sec = nullptr;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    if (nt_off + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader +
        static_cast<size_t>(nt->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER) > pe_file_size) {
        return false;
    }
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (std::memcmp(sec->Name, ".text", 5) == 0)       text_sec  = sec;
        else if (std::memcmp(sec->Name, ".rdata", 6) == 0) rdata_sec = sec;
    }
    if (!text_sec || !rdata_sec) return false;

    const size_t text_raw_sz  = (std::min<size_t>)(text_sec->Misc.VirtualSize,  text_sec->SizeOfRawData);
    const size_t rdata_raw_sz = (std::min<size_t>)(rdata_sec->Misc.VirtualSize, rdata_sec->SizeOfRawData);
    if (text_sec->PointerToRawData + text_raw_sz > pe_file_size ||
        rdata_sec->PointerToRawData + rdata_raw_sz > pe_file_size ||
        rdata_raw_sz <= 24u * 8u) {
        return false;
    }

    const uintptr_t text_va_lo = ib + text_sec->VirtualAddress;
    const uintptr_t text_va_hi = text_va_lo + text_raw_sz;
    const uint8_t*  text_raw   = pe_file_bytes + text_sec->PointerToRawData;

    const uintptr_t va_eval     = ib + ai_rva::kTriggerEvaluate;
    const uintptr_t va_chk      = ib + ai_rva::kTriggerCheckScope;
    const uintptr_t va_and      = ib + ai_rva::kAndTriggerEvalImpl;
    const uintptr_t va_or       = ib + ai_rva::kOrTriggerEvalImpl;
    const uintptr_t va_nor      = ib + ai_rva::kNorTriggerEvalImpl;
    const uintptr_t va_nand     = ib + ai_rva::kNandTriggerEvalImpl;
    const uintptr_t va_scripted = ib + ai_rva::kScriptedTriggerEvalImpl;

    const auto* const qwords = reinterpret_cast<const uintptr_t*>(pe_file_bytes + rdata_sec->PointerToRawData);
    const size_t total_q = rdata_raw_sz / sizeof(uintptr_t);
    const size_t limit_q = total_q - 24u;

    for (size_t i = 0; i < limit_q; ++i) {
        if (qwords[i + 23] != va_chk) continue;
        const uintptr_t slot2 = qwords[i + 2];
        if (slot2 < text_va_lo || slot2 >= text_va_hi) continue;
        const uintptr_t fn_impl = qwords[i + 3];
        const uintptr_t fn_mask = qwords[i + 14];
        if (fn_impl < text_va_lo || fn_impl >= text_va_hi) continue;
        if (fn_mask < text_va_lo || fn_mask + 16u > text_va_hi) continue;

        if (slot2 != va_eval) {
            ++out_summary->scope_override_vtables;
            continue;
        }
        ++out_summary->total_base_eval_vtables;

        uint64_t mask = 0;
        const uint8_t* stub_ptr = text_raw + (fn_mask - text_va_lo);
        if (!s4_ai_decode_scope_mask_stub(stub_ptr, 16u, &mask)) {
            continue;
        }

        ++out_summary->indexed_vtables;
        if (fn_impl == va_and)           ++out_summary->and_vtables;
        else if (fn_impl == va_or)       ++out_summary->or_vtables;
        else if (fn_impl == va_nor)      ++out_summary->nor_vtables;
        else if (fn_impl == va_nand)     ++out_summary->nand_vtables;
        else if (fn_impl == va_scripted) ++out_summary->scripted_vtables;
        else                             ++out_summary->leaf_vtables;
    }

    return true;
}

bool s4_ai_run_trigger_dispatch_selftest() {
    struct MockScope {
        void* const* vt;
        uint64_t     type_mask;
        uint8_t      valid_flag;
        int          valid_calls;
    };
    struct MockTrig {
        void* const* vt;                  // +0x00
        uint8_t      flag8;               // +0x08
        uint8_t      pad0[39];            // +0x09..+0x2f
        void*        extra_scope_30;      // +0x30
        uint8_t      pad1[56];            // +0x38..+0x6f
        void* const* children_70;         // +0x70
        uint32_t     pad2;                // +0x78
        int32_t      count_7c;            // +0x7c
        uint8_t      pad3[360];           // +0x80..+0x1e7
        uint8_t      scripted_expect_1e8; // +0x1e8
        uint8_t      pad4[71];            // +0x1e9..+0x22f
        void*        scripted_inner_230;  // +0x230
        uint8_t      leaf_ret;
        int          leaf_calls;
    };
    static_assert(offsetof(MockTrig, flag8) == ai_rva::kTrigFlagByteOff, "flag8 off");
    static_assert(offsetof(MockTrig, extra_scope_30) == ai_rva::kTrigExtraScopeOff, "extra_scope off");
    static_assert(offsetof(MockTrig, children_70) == ai_rva::kTrigChildrenDataOff, "children +0x70 off");
    static_assert(offsetof(MockTrig, count_7c) == ai_rva::kTrigChildrenCntOff, "count +0x7c off");
    static_assert(offsetof(MockTrig, scripted_expect_1e8) == ai_rva::kTrigScriptedExpectOff, "expect +0x1e8 off");
    static_assert(offsetof(MockTrig, scripted_inner_230) == ai_rva::kTrigScriptedInnerOff, "inner +0x230 off");

    struct TestCtx {
        int              scope_override_calls = 0;
        int              orig_base_calls      = 0;
        S4AiThreadStats* ts                   = nullptr;
    };
    static TestCtx* s_ctx = nullptr;
    S4AiThreadStats local_ts{};
    TestCtx ctx{ 0, 0, &local_ts };
    s_ctx = &ctx;

    auto scope_is_valid = [](void* sc) -> uint8_t {
        auto* ms = static_cast<MockScope*>(sc);
        ++ms->valid_calls;
        return ms->valid_flag;
    };
    auto leaf_eval_impl = [](void* t, void* /*sc*/) -> uint8_t {
        auto* mt = static_cast<MockTrig*>(t);
        ++mt->leaf_calls;
        return mt->leaf_ret;
    };
    auto orig_base_eval = [](void* t, void* sc) -> uint8_t {
        ++s_ctx->orig_base_calls;
        auto* mt = static_cast<MockTrig*>(t);
        int8_t sv = -1;
        for (int32_t i = 0; i < mt->count_7c; ++i) {
            if (eval_trigger_iterative(mt->children_70[i], sc, &sv, s_ctx->ts, false) == 0u) return 0u;
        }
        return 1u;
    };
    auto mock_scope_trig_eval = [](void* t, void* sc) -> uint8_t {
        ++s_ctx->scope_override_calls;
        if (s_ctx->scope_override_calls > 10) return 0u;
        int8_t sv = -1;
        return eval_trigger_iterative(t, sc, &sv, s_ctx->ts, true);
    };

    void* scope_vt[8]{};
    scope_vt[7] = reinterpret_cast<void*>(static_cast<uint8_t (__fastcall*)(void*)>(scope_is_valid));
    MockScope sc{ scope_vt, 0x04ULL, 1u, 0 };

    void* vt_and[24]{};
    void* vt_or[24]{};
    void* vt_nor[24]{};
    void* vt_nand[24]{};
    void* vt_scr[24]{};
    void* vt_leaf[24]{};
    void* vt_scope_trig[24]{};
    vt_scope_trig[2] = reinterpret_cast<void*>(static_cast<TriggerEvalFn>(mock_scope_trig_eval));

    const auto saved_orig_eval = g_ai.orig_trigger_eval;
    const auto saved_va_eval   = g_ai.va_trigger_eval;
    std::vector<TrigVtableEntry> saved_tbl(g_ai.trig_table, g_ai.trig_table + kTrigTableSize);

    std::memset(g_ai.trig_table, 0, sizeof(g_ai.trig_table));
    g_ai.orig_trigger_eval = orig_base_eval;
    g_ai.va_trigger_eval   = 0x11111111ULL;
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_and),  0ULL,    nullptr,        kTrigKindAnd);
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_or),   0ULL,    nullptr,        kTrigKindOr);
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_nor),  0ULL,    nullptr,        kTrigKindNor);
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_nand), 0ULL,    nullptr,        kTrigKindNand);
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_scr),  0ULL,    nullptr,        kTrigKindScripted);
    trig_vt_insert(reinterpret_cast<uintptr_t>(vt_leaf), 0x04ULL, leaf_eval_impl, kTrigKindLeaf);

    MockTrig leaf_t1{}; leaf_t1.vt = vt_leaf; leaf_t1.leaf_ret = 1u;
    MockTrig leaf_t2{}; leaf_t2.vt = vt_leaf; leaf_t2.leaf_ret = 1u;
    MockTrig leaf_f1{}; leaf_f1.vt = vt_leaf; leaf_f1.leaf_ret = 0u;
    MockTrig leaf_f2{}; leaf_f2.vt = vt_leaf; leaf_f2.leaf_ret = 0u;
    MockTrig leaf_unreached{}; leaf_unreached.vt = vt_leaf; leaf_unreached.leaf_ret = 1u;

    // ScopeTrigger (NOT in table) wrapping [leaf_t1, leaf_t2] -> true
    void* scope_kids[2] = { &leaf_t1, &leaf_t2 };
    MockTrig scope_trig{}; scope_trig.vt = vt_scope_trig; scope_trig.children_70 = scope_kids; scope_trig.count_7c = 2;

    // NOR([leaf_f2]) (i.e. NOT = { false }) -> true
    void* nor_kids[1] = { &leaf_f2 };
    MockTrig nor_trig{}; nor_trig.vt = vt_nor; nor_trig.children_70 = nor_kids; nor_trig.count_7c = 1;

    // NAND([leaf_f1, leaf_unreached]) -> short-circuits on leaf_f1==0 to true!
    void* nand_kids[2] = { &leaf_f1, &leaf_unreached };
    MockTrig nand_trig{}; nand_trig.vt = vt_nand; nand_trig.children_70 = nand_kids; nand_trig.count_7c = 2;

    // Scripted(expect=1) wrapping nand_trig -> true
    MockTrig scr_pos{}; scr_pos.vt = vt_scr; scr_pos.scripted_inner_230 = &nand_trig; scr_pos.scripted_expect_1e8 = 1u;

    // OR([scr_pos (true), leaf_unreached]) -> short-circuits to true!
    void* or_kids[2] = { &scr_pos, &leaf_unreached };
    MockTrig or_trig{}; or_trig.vt = vt_or; or_trig.children_70 = or_kids; or_trig.count_7c = 2;

    // Root AND([scope_trig, nor_trig, or_trig]) -> true
    void* root_kids[3] = { &scope_trig, &nor_trig, &or_trig };
    MockTrig root_and{}; root_and.vt = vt_and; root_and.children_70 = root_kids; root_and.count_7c = 3;

    int8_t sv = -1;
    const uint8_t res = eval_trigger_iterative(&root_and, &sc, &sv, ctx.ts, true);

    // Regression test for hk_composite_check_synchronized_v314 with non-zero [text_lo, text_hi)
    // and nested composite child whose vt[25] == &hk_composite_check_synchronized_v314 (outside exe .text)
    const uintptr_t saved_text_lo  = g_ai.text_lo;
    const uintptr_t saved_text_hi  = g_ai.text_hi;
    const uintptr_t saved_rdata_lo = g_ai.rdata_lo;
    const uintptr_t saved_rdata_hi = g_ai.rdata_hi;
    const uintptr_t saved_va_chk   = g_ai.va_trigger_chk_scope;

    auto stub_sync_true = [](void*) -> uint8_t { return 1u; };
    const uintptr_t fn_eval_va = reinterpret_cast<uintptr_t>(static_cast<TriggerEvalFn>(leaf_eval_impl));
    const uintptr_t fn_sync_va = reinterpret_cast<uintptr_t>(static_cast<uint8_t (__fastcall*)(void*)>(stub_sync_true));
    const uintptr_t lo_fn = (fn_eval_va < fn_sync_va) ? fn_eval_va : fn_sync_va;
    const uintptr_t hi_fn = (fn_eval_va > fn_sync_va) ? fn_eval_va : fn_sync_va;

    void* vt_comp_leaf[26]{};
    vt_comp_leaf[2]  = reinterpret_cast<void*>(0x11111111ULL);
    vt_comp_leaf[3]  = reinterpret_cast<void*>(fn_eval_va);
    vt_comp_leaf[14] = reinterpret_cast<void*>(fn_sync_va);
    vt_comp_leaf[24] = reinterpret_cast<void*>(fn_sync_va);
    vt_comp_leaf[25] = reinterpret_cast<void*>(fn_sync_va);

    void* vt_comp_patched[26]{};
    std::memcpy(vt_comp_patched, vt_comp_leaf, sizeof(vt_comp_leaf));
    vt_comp_patched[25] = reinterpret_cast<void*>(&hk_composite_check_synchronized_v314);

    const uintptr_t guard_va = reinterpret_cast<uintptr_t>(&hk_composite_check_synchronized_v314);
    uintptr_t fake_text_lo = lo_fn;
    uintptr_t fake_text_hi = hi_fn + 16u;
    if (guard_va >= fake_text_lo && guard_va < fake_text_hi) {
        fake_text_lo = fn_eval_va;
        fake_text_hi = fn_eval_va + 8u;
        vt_comp_leaf[25] = reinterpret_cast<void*>(fn_eval_va);
    }

    g_ai.text_lo              = fake_text_lo;
    g_ai.text_hi              = fake_text_hi;
    g_ai.rdata_lo             = 0u;
    g_ai.rdata_hi             = 0u;
    g_ai.va_trigger_chk_scope = 0x22222222ULL;

    MockTrig freed_child{}; freed_child.vt = nullptr;
    MockTrig sync_live{}; sync_live.vt = vt_comp_leaf;
    void* nested_kids[1] = { &sync_live };
    MockTrig sync_nested_comp{}; sync_nested_comp.vt = vt_comp_patched; sync_nested_comp.children_70 = nested_kids; sync_nested_comp.count_7c = 1;
    void* sync_kids[4] = { nullptr, &freed_child, &sync_nested_comp, &sync_live };
    MockTrig sync_parent{}; sync_parent.vt = vt_comp_patched; sync_parent.children_70 = sync_kids; sync_parent.count_7c = 4;
    const uint8_t sync_ok = hk_composite_check_synchronized_v314(&sync_parent);

    std::memcpy(g_ai.trig_table, saved_tbl.data(), sizeof(g_ai.trig_table));
    g_ai.orig_trigger_eval    = saved_orig_eval;
    g_ai.va_trigger_eval      = saved_va_eval;
    g_ai.va_trigger_chk_scope = saved_va_chk;
    g_ai.text_lo              = saved_text_lo;
    g_ai.text_hi              = saved_text_hi;
    g_ai.rdata_lo             = saved_rdata_lo;
    g_ai.rdata_hi             = saved_rdata_hi;
    s_ctx = nullptr;

    return res == 1u &&
           sync_ok == 1u &&
           sync_parent.count_7c == 2 &&
           sync_kids[0] == &sync_nested_comp &&
           sync_kids[1] == &sync_live &&
           ctx.scope_override_calls == 1 &&
           ctx.orig_base_calls == 1 &&
           leaf_t1.leaf_calls == 1 &&
           leaf_t2.leaf_calls == 1 &&
           leaf_f1.leaf_calls == 1 &&
           leaf_f2.leaf_calls == 1 &&
           leaf_unreached.leaf_calls == 0 &&
           sc.valid_calls <= 2;
}

// ============================================================================
// Unified Module Lifecycle & JSON Telemetry (mts::v314 contract)
// ============================================================================

AiStatsSnapshot get_opt_ai_stats() {
    AiStatsSnapshot s{};
    s.enabled                 = g_ai.enabled;
    s.installed               = g_ai.installed;
    s.bypass_dist_on          = g_ai.bypass_dist_on;
    s.lpt_on                  = g_ai.lpt_on;
    s.opinion_tls_on          = g_ai.opinion_tls_on;
    s.s4_safepath_on          = g_ai.s4_safepath_on;
    s.s4_fleetpath_on         = g_ai.s4_fleetpath_on;
    s.s4_monthly_on           = g_ai.s4_monthly_on;
    s.s4_trigger_on           = g_ai.s4_trigger_on;
    s.hooks_ok                = g_ai.hooks_ok;
    s.hooks_failed            = g_ai.hooks_failed;

    s.graph_builds             = g_ai.graph_builds.load(std::memory_order_relaxed);
    s.graph_build_total_ms     = qpc_elapsed_ms(0, g_ai.graph_build_qpc_total.load(std::memory_order_relaxed), g_ai.qpc_freq);
    s.last_num_nodes           = g_ai.last_num_nodes.load(std::memory_order_relaxed);
    s.last_num_global_portals  = g_ai.last_num_global_portals.load(std::memory_order_relaxed);
    s.country_matrix_builds    = g_ai.country_matrix_builds.load(std::memory_order_relaxed);
    s.country_snap_dedup_hits  = g_ai.country_snap_dedup_hits.load(std::memory_order_relaxed);
    s.country_snap_unsupported = g_ai.country_snap_unsupported.load(std::memory_order_relaxed);

    s.lpt_dispatches          = g_ai.lpt_dispatches.load(std::memory_order_relaxed);
    s.lpt_countries_sorted    = g_ai.lpt_countries_sorted.load(std::memory_order_relaxed);

    s.verify_limit            = g_ai.verify_limit;
    s.verify_checked          = g_ai.verify_checked.load(std::memory_order_relaxed);
    s.verify_mismatches       = g_ai.verify_mismatches.load(std::memory_order_relaxed);

    s.trig_vtables_indexed    = g_ai.trig_vtables_indexed;
    s.trig_vtables_and        = g_ai.trig_vtables_and;
    s.trig_vtables_or         = g_ai.trig_vtables_or;
    s.trig_vtables_nor        = g_ai.trig_vtables_nor;
    s.trig_vtables_nand       = g_ai.trig_vtables_nand;
    s.trig_vtables_scripted   = g_ai.trig_vtables_scripted;
    s.trig_vtables_leaf       = g_ai.trig_vtables_leaf;
    s.s4_verify_every         = g_ai.s4_verify_every;

    auto accum_s4 = [&](const S4AiThreadStats& ts) {
        s.safepath_calls         += ts.safepath_calls;
        s.safepath_cache_hits    += ts.safepath_cache_hits;
        s.safepath_resumed       += ts.safepath_resumed;
        s.safepath_fresh         += ts.safepath_fresh;
        s.safepath_fallbacks     += ts.safepath_fallbacks;
        s.bypass_canuse_calls    += ts.bypass_canuse_calls;
        s.bypass_canuse_hits     += ts.bypass_canuse_hits;

        s.fleetpath_calls        += ts.fleetpath_calls;
        s.fleetpath_cache_hits   += ts.fleetpath_cache_hits;
        s.fleetpath_resumed      += ts.fleetpath_resumed;
        s.fleetpath_fresh        += ts.fleetpath_fresh;
        s.fleetpath_fallbacks    += ts.fleetpath_fallbacks;

        s.trig_eval_calls        += ts.trig_eval_calls;
        s.trig_and_calls         += ts.trig_and_calls;
        s.trig_or_calls          += ts.trig_or_calls;
        s.trig_nor_calls         += ts.trig_nor_calls;
        s.trig_nand_calls        += ts.trig_nand_calls;
        s.trig_nodes_fast        += ts.trig_nodes_fast;
        s.trig_table_misses      += ts.trig_table_misses;
        s.trig_scope_fallbacks   += ts.trig_scope_fallbacks;

        s.s4_verify_checks       += ts.verify_checks;
        s.s4_verify_mismatches   += ts.verify_mismatches;
    };

    const uint32_t cnt = g_ai.slot_count.load(std::memory_order_acquire);
    const uint32_t lim = (cnt < kMaxAiThreads) ? cnt : kMaxAiThreads;
    for (uint32_t i = 0u; i < lim; ++i) {
        const UnifiedAiThreadSlot* const slot = g_ai.slots[i].load(std::memory_order_acquire);
        if (!slot) continue;
        const AiThreadCache& tc = slot->portal_cache;
        s.queries_weighted_fast      += tc.queries_weighted_fast;
        s.queries_hops_fast          += tc.queries_hops_fast;
        s.queries_norelay_fast       += tc.queries_norelay_fast;
        s.queries_alwaysbp_fast      += tc.queries_alwaysbp_fast;
        s.queries_zero_bypasses      += tc.queries_zero_bypasses;
        s.queries_fallback           += tc.queries_fallback;
        s.dst_cache_hits             += tc.dst_cache_hits;
        s.dst_cache_misses           += tc.dst_cache_misses;
        s.queries_bidir_cold         += tc.queries_bidir_cold;
        s.queries_resumable_promoted += tc.queries_resumable_promoted;
        s.diplo_chunks_total         += tc.diplo_chunks_total;
        s.diplo_tls_propagated       += tc.diplo_tls_propagated;
        accum_s4(slot->s4_stats);
    }
    accum_s4(g_ai.s4_overflow_stats);
    return s;
}

OptModuleResult init_opt_ai(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "v314_ai";

    // Stage 3B toggles (MTS_OPT_AI)
    const bool master_3b      = mts::mts_env_bool(L"MTS_OPT_AI", false);
    const bool bypass_on      = mts::mts_env_bool(L"MTS_OPT_AI_BYPASSDIST", master_3b);
    const bool lpt_on         = mts::mts_env_bool(L"MTS_OPT_AI_LPT",        master_3b);
    const bool opinion_on     = mts::mts_env_bool(L"MTS_OPT_AI_OPINIONTLS", master_3b);

    // Stage 4 toggles (MTS_OPT_S4_AI)
    const bool master_s4      = mts::mts_env_bool(L"MTS_OPT_S4_AI", false);
    const bool s4_safepath_on = mts::mts_env_bool(L"MTS_OPT_S4_AI_SAFEPATH",  master_s4);
    const bool s4_fleet_on    = mts::mts_env_bool(L"MTS_OPT_S4_AI_FLEETPATH", master_s4);
    const bool s4_monthly_on  = mts::mts_env_bool(L"MTS_OPT_S4_AI_MONTHLY",   master_s4);
    const bool s4_trigger_on  = mts::mts_env_bool(L"MTS_OPT_S4_AI_TRIGGER",   master_s4);
    const bool uaf_guard_on   = mts::mts_env_bool(L"MTS_OPT_TRIGGER_UAF_GUARD",
                                                  master_s4 || s4_trigger_on || mts::mts_env_bool(L"MTS_OPT_ALLOCATOR", false));

    const bool any_enabled =
        master_3b || bypass_on || lpt_on || opinion_on ||
        master_s4 || s4_safepath_on || s4_fleet_on || s4_monthly_on || s4_trigger_on || uaf_guard_on;

    if (!any_enabled) {
        g_ai.enabled   = false;
        g_ai.installed = false;
        res.enabled    = false;
        res.installed  = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_AI=0, MTS_OPT_S4_AI=0)");
        return res;
    }

    res.enabled          = true;
    g_ai.enabled         = true;
    g_ai.bypass_dist_on  = bypass_on;
    g_ai.lpt_on          = lpt_on;
    g_ai.opinion_tls_on  = opinion_on;
    g_ai.s4_safepath_on  = s4_safepath_on;
    g_ai.s4_fleetpath_on = s4_fleet_on;
    g_ai.s4_monthly_on   = s4_monthly_on;
    g_ai.s4_trigger_on   = s4_trigger_on;
    g_ai.uaf_guard_on    = uaf_guard_on;

    g_ai.exe_base        = ctx.exe_base;
    g_ai.physical_cores  = ctx.physical_cores;
    g_ai.log_fn          = ctx.log_fn;
    g_ai.hooks_ok        = 0u;
    g_ai.hooks_failed    = 0u;

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_ai.qpc_freq = (freq.QuadPart > 0) ? freq.QuadPart : 1;

    wchar_t vbuf[64] = {};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_AI_VERIFY", vbuf, _countof(vbuf));
    g_ai.verify_limit = (vlen > 0 && vlen < _countof(vbuf)) ? parse_ai_verify_limit(vbuf) : 0u;

    wchar_t s4_vbuf[32] = {};
    const DWORD s4_vlen = GetEnvironmentVariableW(L"MTS_S4_AI_VERIFY", s4_vbuf, _countof(s4_vbuf));
    if (s4_vlen > 0u && s4_vlen < _countof(s4_vbuf) &&
        (_wcsicmp(s4_vbuf, L"all") == 0 || _wcsicmp(s4_vbuf, L"true") == 0 ||
         _wcsicmp(s4_vbuf, L"yes") == 0 || _wcsicmp(s4_vbuf, L"on") == 0))
    {
        g_ai.s4_verify_every = 1u;
    } else {
        const int ver_int = mts::mts_env_int(L"MTS_S4_AI_VERIFY", 0);
        g_ai.s4_verify_every = (ver_int > 0) ? static_cast<uint32_t>(ver_int) : 0u;
    }

    if (g_ai.tls_idx == TLS_OUT_OF_INDEXES) {
        g_ai.tls_idx = TlsAlloc();
        g_ai.fast_teb_tls = probe_fast_teb_tls(g_ai.tls_idx);
    }

    const uintptr_t base = ctx.exe_base;
    g_ai.fn_country_can_enter    = reinterpret_cast<CountryCanEnterSysFn>(base + ai_rva::kCountryCanEnterSys);
    g_ai.fn_ai_safe_pass_pred    = reinterpret_cast<AiSafePassPredFn>(base + ai_rva::kAiSafePathPassPred);
    g_ai.fn_ai_safe_edge_cost    = reinterpret_cast<AiSafeEdgeCostFn>(base + ai_rva::kAiSafePathEdgeCost);
    g_ai.fn_pdx_ptr_arr_insert   = reinterpret_cast<PdxPtrArrInsertFn>(base + ai_rva::kPdxPtrArrayInsert);

    g_ai.fn_fleet_hyper_allow    = reinterpret_cast<FleetHyperAllowFn>(base + ai_rva::kFleetHyperlaneAllowed);
    g_ai.fn_fleet_pass_std       = reinterpret_cast<FleetPassPredFn>(base + ai_rva::kFleetPassPredStd);
    g_ai.fn_fleet_pass_alt       = reinterpret_cast<FleetPassPredFn>(base + ai_rva::kFleetPassPredAlt);
    g_ai.fn_fleet_edge_cost      = reinterpret_cast<FleetEdgeCostFn>(base + ai_rva::kFleetEdgeCost);
    g_ai.fn_fleet_emit_list      = reinterpret_cast<FleetPathEmitListFn>(base + ai_rva::kFleetPathEmitList);
    g_ai.fn_country_hazard_check = reinterpret_cast<CountryHazardCheckFn>(base + ai_rva::kCountryHazardCheck);

    // IMPORTANT: Scan .rdata for all 989+1 CTrigger vtables BEFORE installing any .text detours!
    if (s4_trigger_on || uaf_guard_on) {
        build_trigger_vtable_index(base);
    }
    if (uaf_guard_on) {
        install_composite_check_sync_guard_v314();
    }

    const mts::HookTxMark tx = mts::mts_hook_tx_begin();

    auto install_idx = [&](size_t idx, void* detour_fn, void** out_orig) -> bool {
        const AiHookVerifyEntry& e = kAiVerifyTable[idx];
        if (mts::mts_install_detour(e.name, base + e.rva, detour_fn, out_orig, e.expected_bytes, e.len)) {
            ++g_ai.hooks_ok;
            return true;
        }
        ++g_ai.hooks_failed;
        return false;
    };

    // --- Stage 3B Installations ---
    if (bypass_on) {
        install_idx(kVIdx_DistWeighted,  reinterpret_cast<void*>(&detour_get_bypass_dist_weighted),
                    reinterpret_cast<void**>(&g_ai.orig_dist_weighted));
        install_idx(kVIdx_DistHops,      reinterpret_cast<void*>(&detour_get_bypass_dist_hops),
                    reinterpret_cast<void**>(&g_ai.orig_dist_hops));
        install_idx(kVIdx_DistNoRelay,   reinterpret_cast<void*>(&detour_get_bypass_dist_norelay),
                    reinterpret_cast<void**>(&g_ai.orig_dist_norelay));
        install_idx(kVIdx_DistAlwaysBp,  reinterpret_cast<void*>(&detour_get_bypass_dist_alwaysbp),
                    reinterpret_cast<void**>(&g_ai.orig_dist_alwaysbp));
        install_idx(kVIdx_NearestBypass, reinterpret_cast<void*>(&detour_compute_nearest_bypass),
                    reinterpret_cast<void**>(&g_ai.orig_nearest_bypass));
    }

    if (bypass_on || lpt_on) {
        install_idx(kVIdx_AiDispatchTptN, reinterpret_cast<void*>(&detour_ai_parallel_tptn),
                    reinterpret_cast<void**>(&g_ai.orig_ai_tptn));
        install_idx(kVIdx_AiDispatchTpt1, reinterpret_cast<void*>(&detour_ai_parallel_tpt1),
                    reinterpret_cast<void**>(&g_ai.orig_ai_tpt1));
    }

    if (opinion_on) {
        install_idx(kVIdx_DiploChunk, reinterpret_cast<void*>(&detour_diplo_parallel_chunk),
                    reinterpret_cast<void**>(&g_ai.orig_diplo_chunk));
    }

    // --- Stage 4 Installations ---
    if (s4_safepath_on || s4_fleet_on) {
        install_idx(kVIdx_BypassCanUse, reinterpret_cast<void*>(&detour_bypass_can_country_use),
                    reinterpret_cast<void**>(&g_ai.orig_bypass_can_use));
    }
    if (s4_safepath_on && g_ai.orig_bypass_can_use != nullptr) {
        install_idx(kVIdx_AiFindSafePath, reinterpret_cast<void*>(&detour_ai_find_safe_path),
                    reinterpret_cast<void**>(&g_ai.orig_ai_find_safe_path));
    }
    if (s4_fleet_on) {
        if (!g_ai.orig_bypass_can_use) {
            g_ai.orig_bypass_can_use = reinterpret_cast<BypassCanUse4Fn>(base + ai_rva::kBypassCanCountryUse);
        }
        install_idx(kVIdx_FleetPathStd, reinterpret_cast<void*>(&detour_fleet_path_std),
                    reinterpret_cast<void**>(&g_ai.orig_fleet_path_std));
        install_idx(kVIdx_FleetPathAlt, reinterpret_cast<void*>(&detour_fleet_path_alt),
                    reinterpret_cast<void**>(&g_ai.orig_fleet_path_alt));
    }

    if (s4_monthly_on) {
        for (const auto& ps : kSumCountryPatchSpecs) {
            if (mts::mts_apply_code_patch(ps.name, base + ps.rva, ps.expected, ps.patched, ps.len)) {
                ++g_ai.hooks_ok;
            } else {
                ++g_ai.hooks_failed;
            }
        }
    }

    if (s4_trigger_on && g_ai.trig_vtables_indexed > 0u) {
        // Install composite EvalImpl hooks before TriggerEvaluate so orig_* pointers are valid immediately!
        const bool ok_and  = install_idx(kVIdx_TrigAnd,  reinterpret_cast<void*>(&detour_and_trigger_eval),
                                         reinterpret_cast<void**>(&g_ai.orig_and_trigger_eval));
        const bool ok_or   = install_idx(kVIdx_TrigOr,   reinterpret_cast<void*>(&detour_or_trigger_eval),
                                         reinterpret_cast<void**>(&g_ai.orig_or_trigger_eval));
        const bool ok_nor  = install_idx(kVIdx_TrigNor,  reinterpret_cast<void*>(&detour_nor_trigger_eval),
                                         reinterpret_cast<void**>(&g_ai.orig_nor_trigger_eval));
        const bool ok_nand = install_idx(kVIdx_TrigNand, reinterpret_cast<void*>(&detour_nand_trigger_eval),
                                         reinterpret_cast<void**>(&g_ai.orig_nand_trigger_eval));
        if (ok_and && ok_or && ok_nor && ok_nand) {
            install_idx(kVIdx_TrigEval, reinterpret_cast<void*>(&detour_trigger_evaluate),
                        reinterpret_cast<void**>(&g_ai.orig_trigger_eval));
        }
    }

    if (g_ai.hooks_failed > 0u) {
        mts::mts_hook_tx_rollback(tx);
        uninstall_composite_check_sync_guard_v314();
        g_ai.orig_dist_weighted      = nullptr;
        g_ai.orig_dist_hops          = nullptr;
        g_ai.orig_dist_norelay       = nullptr;
        g_ai.orig_dist_alwaysbp      = nullptr;
        g_ai.orig_nearest_bypass     = nullptr;
        g_ai.orig_ai_tptn            = nullptr;
        g_ai.orig_ai_tpt1            = nullptr;
        g_ai.orig_diplo_chunk        = nullptr;
        g_ai.orig_bypass_can_use     = nullptr;
        g_ai.orig_ai_find_safe_path  = nullptr;
        g_ai.orig_fleet_path_std     = nullptr;
        g_ai.orig_fleet_path_alt     = nullptr;
        g_ai.orig_and_trigger_eval   = nullptr;
        g_ai.orig_or_trigger_eval    = nullptr;
        g_ai.orig_nor_trigger_eval   = nullptr;
        g_ai.orig_nand_trigger_eval  = nullptr;
        g_ai.orig_trigger_eval       = nullptr;
        g_ai.hooks_ok                = 0u;
    }

    g_ai.installed   = ((g_ai.hooks_ok > 0u || g_ai.check_sync_vt_patched > 0u) && g_ai.hooks_failed == 0u);
    res.installed    = g_ai.installed;
    res.hooks_ok     = g_ai.hooks_ok + (g_ai.check_sync_vt_patched > 0u && g_ai.hooks_ok == 0u ? 1u : 0u);
    res.hooks_failed = g_ai.hooks_failed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "3B[bp=%d(bidir_csr) lpt=%d tls=%d] S4[safe=%d flt=%d sum=%d trig=%d(vt=%u)] ok=%u fail=%u",
        bypass_on ? 1 : 0,
        lpt_on ? 1 : 0,
        opinion_on ? 1 : 0,
        s4_safepath_on ? 1 : 0,
        s4_fleet_on ? 1 : 0,
        s4_monthly_on ? 1 : 0,
        s4_trigger_on ? 1 : 0,
        g_ai.trig_vtables_indexed,
        g_ai.hooks_ok,
        g_ai.hooks_failed);

    return res;
}

void shutdown_opt_ai(bool process_terminating) {
    if (!g_ai.enabled) return;
    if (!process_terminating) {
        uninstall_composite_check_sync_guard_v314();
        GalaxyHyperlaneGraph* g = g_ai.active_graph.exchange(nullptr, std::memory_order_acq_rel);
        delete g;
        for (uint32_t i = 0u; i < kMaxCountrySlots; ++i) {
            g_ai.country_slots[i].snap_standard.store(nullptr, std::memory_order_release);
            g_ai.country_slots[i].snap_no_relay.store(nullptr, std::memory_order_release);
            g_ai.country_slots[i].snap_always_bp.store(nullptr, std::memory_order_release);
            g_ai.country_slots[i].tick_gen_std.store(0u, std::memory_order_relaxed);
            g_ai.country_slots[i].tick_gen_norelay.store(0u, std::memory_order_relaxed);
            g_ai.country_slots[i].tick_gen_always.store(0u, std::memory_order_relaxed);
            g_ai.country_slots[i].owned_standard.reset();
            g_ai.country_slots[i].owned_no_relay.reset();
            g_ai.country_slots[i].owned_always_bp.reset();
        }

        AcquireSRWLockExclusive(&g_ai.shared_snap_lock);
        g_ai.shared_snap_pool.clear();
        g_ai.shared_pool_epoch = 0u;
        ReleaseSRWLockExclusive(&g_ai.shared_snap_lock);

        gc_retired_snapshots_single_threaded();

        const uint32_t cnt = g_ai.slot_count.load(std::memory_order_acquire);
        const uint32_t lim = (cnt < kMaxAiThreads) ? cnt : kMaxAiThreads;
        for (uint32_t i = 0u; i < lim; ++i) {
            UnifiedAiThreadSlot* const slot = g_ai.slots[i].exchange(nullptr, std::memory_order_acq_rel);
            if (slot) {
                release_ai_thread_cache_scratch(&slot->portal_cache);
                if (slot->safepath_sc)  VirtualFree(slot->safepath_sc,  0, MEM_RELEASE);
                if (slot->fleetpath_sc) VirtualFree(slot->fleetpath_sc, 0, MEM_RELEASE);
                VirtualFree(slot, 0, MEM_RELEASE);
            }
        }
        g_ai.slot_count.store(0u, std::memory_order_release);

        if (g_ai.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_ai.tls_idx);
            g_ai.tls_idx = TLS_OUT_OF_INDEXES;
            g_ai.fast_teb_tls = false;
        }
    }
    g_ai.installed = false;
}

void append_opt_ai_json(char* buf, size_t buf_cap, size_t* pos) {
    const AiStatsSnapshot s = get_opt_ai_stats();
    if (!s.enabled) {
        mts::mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    mts::mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"bypass_dist\": %s, "
        "\"lpt\": %s, "
        "\"opinion_tls\": %s, "
        "\"s4_safepath\": %s, "
        "\"s4_fleetpath\": %s, "
        "\"s4_monthly\": %s, "
        "\"s4_trigger\": %s, "
        "\"graph_builds\": %llu, "
        "\"graph_build_ms\": %.2f, "
        "\"last_nodes\": %u, "
        "\"last_global_portals\": %u, "
        "\"country_matrix_builds\": %llu, "
        "\"country_snap_dedup_hits\": %llu, "
        "\"country_snap_unsupported\": %llu, "
        "\"queries_weighted_fast\": %llu, "
        "\"queries_hops_fast\": %llu, "
        "\"queries_norelay_fast\": %llu, "
        "\"queries_alwaysbp_fast\": %llu, "
        "\"queries_zero_bypasses\": %llu, "
        "\"queries_fallback\": %llu, "
        "\"dst_cache_hits\": %llu, "
        "\"dst_cache_misses\": %llu, "
        "\"queries_bidir_cold\": %llu, "
        "\"queries_resumable_promoted\": %llu, "
        "\"lpt_dispatches\": %llu, "
        "\"lpt_countries_sorted\": %llu, "
        "\"diplo_chunks_total\": %llu, "
        "\"diplo_tls_propagated\": %llu, "
        "\"verify_limit\": %llu, "
        "\"verify_checked\": %llu, "
        "\"verify_mismatches\": %llu, "
        "\"safepath_calls\": %llu, "
        "\"safepath_cache_hits\": %llu, "
        "\"safepath_resumed\": %llu, "
        "\"safepath_fresh\": %llu, "
        "\"safepath_fallbacks\": %llu, "
        "\"bypass_canuse_calls\": %llu, "
        "\"bypass_canuse_hits\": %llu, "
        "\"fleetpath_calls\": %llu, "
        "\"fleetpath_cache_hits\": %llu, "
        "\"fleetpath_resumed\": %llu, "
        "\"fleetpath_fresh\": %llu, "
        "\"fleetpath_fallbacks\": %llu, "
        "\"trig_vtables_indexed\": %u, "
        "\"trig_vtables_and\": %u, "
        "\"trig_vtables_or\": %u, "
        "\"trig_vtables_nor\": %u, "
        "\"trig_vtables_nand\": %u, "
        "\"trig_vtables_scripted\": %u, "
        "\"trig_vtables_leaf\": %u, "
        "\"trig_eval_calls\": %llu, "
        "\"trig_and_calls\": %llu, "
        "\"trig_or_calls\": %llu, "
        "\"trig_nor_calls\": %llu, "
        "\"trig_nand_calls\": %llu, "
        "\"trig_nodes_fast\": %llu, "
        "\"trig_table_misses\": %llu, "
        "\"trig_scope_fallbacks\": %llu, "
        "\"s4_verify_every\": %u, "
        "\"s4_verify_checks\": %llu, "
        "\"s4_verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.bypass_dist_on ? "true" : "false",
        s.lpt_on ? "true" : "false",
        s.opinion_tls_on ? "true" : "false",
        s.s4_safepath_on ? "true" : "false",
        s.s4_fleetpath_on ? "true" : "false",
        s.s4_monthly_on ? "true" : "false",
        s.s4_trigger_on ? "true" : "false",
        static_cast<unsigned long long>(s.graph_builds),
        s.graph_build_total_ms,
        s.last_num_nodes,
        s.last_num_global_portals,
        static_cast<unsigned long long>(s.country_matrix_builds),
        static_cast<unsigned long long>(s.country_snap_dedup_hits),
        static_cast<unsigned long long>(s.country_snap_unsupported),
        static_cast<unsigned long long>(s.queries_weighted_fast),
        static_cast<unsigned long long>(s.queries_hops_fast),
        static_cast<unsigned long long>(s.queries_norelay_fast),
        static_cast<unsigned long long>(s.queries_alwaysbp_fast),
        static_cast<unsigned long long>(s.queries_zero_bypasses),
        static_cast<unsigned long long>(s.queries_fallback),
        static_cast<unsigned long long>(s.dst_cache_hits),
        static_cast<unsigned long long>(s.dst_cache_misses),
        static_cast<unsigned long long>(s.queries_bidir_cold),
        static_cast<unsigned long long>(s.queries_resumable_promoted),
        static_cast<unsigned long long>(s.lpt_dispatches),
        static_cast<unsigned long long>(s.lpt_countries_sorted),
        static_cast<unsigned long long>(s.diplo_chunks_total),
        static_cast<unsigned long long>(s.diplo_tls_propagated),
        static_cast<unsigned long long>(s.verify_limit),
        static_cast<unsigned long long>(s.verify_checked),
        static_cast<unsigned long long>(s.verify_mismatches),
        static_cast<unsigned long long>(s.safepath_calls),
        static_cast<unsigned long long>(s.safepath_cache_hits),
        static_cast<unsigned long long>(s.safepath_resumed),
        static_cast<unsigned long long>(s.safepath_fresh),
        static_cast<unsigned long long>(s.safepath_fallbacks),
        static_cast<unsigned long long>(s.bypass_canuse_calls),
        static_cast<unsigned long long>(s.bypass_canuse_hits),
        static_cast<unsigned long long>(s.fleetpath_calls),
        static_cast<unsigned long long>(s.fleetpath_cache_hits),
        static_cast<unsigned long long>(s.fleetpath_resumed),
        static_cast<unsigned long long>(s.fleetpath_fresh),
        static_cast<unsigned long long>(s.fleetpath_fallbacks),
        s.trig_vtables_indexed,
        s.trig_vtables_and,
        s.trig_vtables_or,
        s.trig_vtables_nor,
        s.trig_vtables_nand,
        s.trig_vtables_scripted,
        s.trig_vtables_leaf,
        static_cast<unsigned long long>(s.trig_eval_calls),
        static_cast<unsigned long long>(s.trig_and_calls),
        static_cast<unsigned long long>(s.trig_or_calls),
        static_cast<unsigned long long>(s.trig_nor_calls),
        static_cast<unsigned long long>(s.trig_nand_calls),
        static_cast<unsigned long long>(s.trig_nodes_fast),
        static_cast<unsigned long long>(s.trig_table_misses),
        static_cast<unsigned long long>(s.trig_scope_fallbacks),
        s.s4_verify_every,
        static_cast<unsigned long long>(s.s4_verify_checks),
        static_cast<unsigned long long>(s.s4_verify_mismatches));
}

} // namespace mts::v314
