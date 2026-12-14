#include "../../src/macos/mac_config.h"
#include "../../src/macos/mac_hook.h"
#include "../../src/macos/mac_module.h"
#include "../../src/macos/mac_topology.h"

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <unistd.h>

namespace {

int g_pass_count = 0;
int g_fail_count = 0;

#define TEST_CHECK(cond, fmt, ...)                                                      \
    do {                                                                                \
        if (cond) {                                                                     \
            ++g_pass_count;                                                             \
        } else {                                                                        \
            ++g_fail_count;                                                             \
            std::fprintf(stderr, "[FAIL] %s:%d: " fmt "\n",                             \
                         __FILE__, __LINE__, ##__VA_ARGS__);                            \
        }                                                                               \
    } while (0)

} // namespace

// Global referenced by `ADRP` stolen-instruction test (`_g_mac_test_magic`).
extern "C" uint64_t g_mac_test_magic = 0x1122334455667788ULL;
extern "C" uint64_t g_mac_bl_observed_lr = 0;

// AAPCS64 >16-byte struct returned indirectly via X8 (`sret` register!).
struct BigStruct24 {
    uint64_t a;
    uint64_t b;
    uint64_t c;
};

extern "C" {

// Pack all synthetic target functions into a single 16 KiB-aligned `__TEXT,__text` block
// so we deterministically test 10+ simultaneous `mach_vm_remap` hooks on the SAME 16 KiB page
// and every ARM64 stolen-instruction relocation class on real Apple Silicon hardware.
__asm__(
    ".text\n"
    ".p2align 14\n"

    // 1. Standard prologue `stp x29, x30, [sp, #-16]!` + AAPCS64 X0..X7 + X8 (sret) + D0..D7
    ".globl _asm_fn_aapcs64_full\n"
    "_asm_fn_aapcs64_full:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    add x9, x0, x1\n"
    "    add x9, x9, x2\n"
    "    add x9, x9, x3\n"
    "    add x10, x4, x5\n"
    "    add x10, x10, x6\n"
    "    add x10, x10, x7\n"
    "    fadd d16, d0, d1\n"
    "    fadd d16, d16, d2\n"
    "    fadd d16, d16, d3\n"
    "    fadd d17, d4, d5\n"
    "    fadd d17, d17, d6\n"
    "    fadd d17, d17, d7\n"
    "    fadd d16, d16, d17\n"
    "    fcvtzs x11, d16\n"
    "    str x9,  [x8, #0]\n"
    "    str x10, [x8, #8]\n"
    "    str x11, [x8, #16]\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"

    // 2. Stolen `ADRP X9, _g_mac_test_magic@PAGE`
    ".p2align 4\n"
    ".globl _asm_fn_adrp_magic\n"
    "_asm_fn_adrp_magic:\n"
    "    adrp x9, _g_mac_test_magic@PAGE\n"
    "    ldr  x9, [x9, _g_mac_test_magic@PAGEOFF]\n"
    "    add  x0, x0, x9\n"
    "    ret\n"

    // 3. Stolen `ADR X10, L_adr_const`
    ".p2align 4\n"
    ".globl _asm_fn_adr_const\n"
    "_asm_fn_adr_const:\n"
    "    adr x10, L_adr_const\n"
    "    ldr x10, [x10]\n"
    "    eor x0, x0, x10\n"
    "    ret\n"
    ".p2align 3\n"
    "L_adr_const:\n"
    "    .quad 0xCAFEBABE12345678\n"

    // 4. Stolen `B.EQ` (entered via `_asm_call_b_eq` which sets NZCV via `cmp x0, x1`)
    ".p2align 4\n"
    ".globl _asm_call_b_eq\n"
    "_asm_call_b_eq:\n"
    "    cmp x0, x1\n"
    "    b   _asm_fn_b_eq_stolen\n"

    ".p2align 4\n"
    ".globl _asm_fn_b_eq_stolen\n"
    "_asm_fn_b_eq_stolen:\n"
    "    b.eq L_beq_taken\n"
    "    mov  x0, #222\n"
    "    ret\n"
    "L_beq_taken:\n"
    "    mov  x0, #111\n"
    "    ret\n"

    // 5. Stolen `CBZ X0, L_cbz_zero`
    ".p2align 4\n"
    ".globl _asm_fn_cbz\n"
    "_asm_fn_cbz:\n"
    "    cbz x0, L_cbz_zero\n"
    "    add x0, x0, #50\n"
    "    ret\n"
    "L_cbz_zero:\n"
    "    mov x0, #999\n"
    "    ret\n"

    // 6. Stolen `CBNZ W0, L_cbnz_nz`
    ".p2align 4\n"
    ".globl _asm_fn_cbnz_w\n"
    "_asm_fn_cbnz_w:\n"
    "    cbnz w0, L_cbnz_nz\n"
    "    mov  w0, #77\n"
    "    ret\n"
    "L_cbnz_nz:\n"
    "    add  w0, w0, #10\n"
    "    ret\n"

    // 7. Stolen `TBNZ X0, #37, L_tbnz_set` (tests 64-bit b5=1 bit #37)
    ".p2align 4\n"
    ".globl _asm_fn_tbnz37\n"
    "_asm_fn_tbnz37:\n"
    "    tbnz x0, #37, L_tbnz_set\n"
    "    mov  x0, #12\n"
    "    ret\n"
    "L_tbnz_set:\n"
    "    mov  x0, #34\n"
    "    ret\n"

    // 8. Stolen `BL _asm_bl_leaf_helper` at offset 0 (caller stashes outer LR in X15)
    ".p2align 4\n"
    "_asm_bl_leaf_helper:\n"
    "    adrp x11, _g_mac_bl_observed_lr@PAGE\n"
    "    str  x30, [x11, _g_mac_bl_observed_lr@PAGEOFF]\n"
    "    add  x0, x0, #100\n"
    "    ret\n"

    ".p2align 4\n"
    ".globl _asm_call_bl_stolen\n"
    "_asm_call_bl_stolen:\n"
    "    mov x15, x30\n"
    "    b   _asm_fn_bl_stolen\n"

    ".p2align 4\n"
    ".globl _asm_fn_bl_stolen\n"
    "_asm_fn_bl_stolen:\n"
    "    bl  _asm_bl_leaf_helper\n"
    "    lsl x0, x0, #1\n"
    "    ret x15\n"

    // 9. Stolen unconditional `B _asm_b_tail_body`
    ".p2align 4\n"
    "_asm_b_tail_body:\n"
    "    add x0, x0, #321\n"
    "    ret\n"

    ".p2align 4\n"
    ".globl _asm_fn_b_uncond\n"
    "_asm_fn_b_uncond:\n"
    "    b _asm_b_tail_body\n"
    "    nop\n"
    "    nop\n"

    // 10. Stolen literal `LDR X9, L_lit_x64`
    ".p2align 4\n"
    ".globl _asm_fn_ldr_lit_x\n"
    "_asm_fn_ldr_lit_x:\n"
    "    ldr x9, L_lit_x64\n"
    "    add x0, x0, x9\n"
    "    ret\n"
    ".p2align 3\n"
    "L_lit_x64:\n"
    "    .quad 0x0102030405060708\n"

    // 11. Stolen SIMD/FP literal `LDR D8, L_lit_f64` (using volatile D7, not callee-saved D8!)
    ".p2align 4\n"
    ".globl _asm_fn_ldr_lit_d\n"
    "_asm_fn_ldr_lit_d:\n"
    "    ldr  d7, L_lit_f64\n"
    "    fadd d0, d0, d7\n"
    "    ret\n"
    ".p2align 3\n"
    "L_lit_f64:\n"
    "    .quad 0x4029000000000000\n" // 12.5 in IEEE-754 double

    // 12. Stolen `BTI c` (`0xD503245F`)
    ".p2align 4\n"
    ".globl _asm_fn_bti_c\n"
    "_asm_fn_bti_c:\n"
    "    .inst 0xD503245F\n"
    "    add x0, x0, #88\n"
    "    ret\n"

    // 13. Unsupported stolen instructions that MUST be rejected cleanly
    ".p2align 4\n"
    ".globl _asm_fn_bad_ret\n"
    "_asm_fn_bad_ret:\n"
    "    ret\n"
    "    nop\n"
    "    nop\n"

    ".p2align 4\n"
    ".globl _asm_fn_bad_br\n"
    "_asm_fn_bad_br:\n"
    "    br x0\n"
    "    nop\n"
    "    nop\n"

    ".p2align 4\n"
    ".globl _asm_fn_bad_paciasp\n"
    "_asm_fn_bad_paciasp:\n"
    "    .inst 0xD503233F\n"
    "    nop\n"
    "    ret\n"
);

BigStruct24 asm_fn_aapcs64_full(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    double d0, double d1, double d2, double d3,
    double d4, double d5, double d6, double d7);

uint64_t asm_fn_adrp_magic(uint64_t x);
uint64_t asm_fn_adr_const(uint64_t x);
uint64_t asm_call_b_eq(uint64_t a, uint64_t b);
uint64_t asm_fn_b_eq_stolen(uint64_t a, uint64_t b);
uint64_t asm_fn_cbz(uint64_t x);
uint32_t asm_fn_cbnz_w(uint32_t x);
uint64_t asm_fn_tbnz37(uint64_t x);
uint64_t asm_call_bl_stolen(uint64_t x);
uint64_t asm_fn_bl_stolen(uint64_t x);
uint64_t asm_fn_b_uncond(uint64_t x);
uint64_t asm_fn_ldr_lit_x(uint64_t x);
double   asm_fn_ldr_lit_d(double x);
uint64_t asm_fn_bti_c(uint64_t x);

void asm_fn_bad_ret();
void asm_fn_bad_br();
void asm_fn_bad_paciasp();

} // extern "C"

namespace {

using FnAapcs64Full = BigStruct24 (*)(
    uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t,
    double, double, double, double,
    double, double, double, double);
using FnU64_U64 = uint64_t (*)(uint64_t);
using FnU32_U32 = uint32_t (*)(uint32_t);
using FnF64_F64 = double (*)(double);

FnAapcs64Full g_orig_aapcs64   = nullptr;
FnU64_U64     g_orig_adrp      = nullptr;
FnU64_U64     g_orig_adr       = nullptr;
FnU64_U64     g_orig_cbz       = nullptr;
FnU32_U32     g_orig_cbnz_w    = nullptr;
FnU64_U64     g_orig_tbnz37    = nullptr;
FnU64_U64     g_orig_b_uncond  = nullptr;
FnU64_U64     g_orig_ldr_x     = nullptr;
FnF64_F64     g_orig_ldr_d     = nullptr;
FnU64_U64     g_orig_bti_c     = nullptr;

std::atomic<uint32_t> g_hits_aapcs64{0};
std::atomic<uint32_t> g_hits_adrp{0};
std::atomic<uint32_t> g_hits_adr{0};
std::atomic<uint32_t> g_hits_cbz{0};
std::atomic<uint32_t> g_hits_cbnz_w{0};
std::atomic<uint32_t> g_hits_tbnz37{0};
std::atomic<uint32_t> g_hits_b_uncond{0};
std::atomic<uint32_t> g_hits_ldr_x{0};
std::atomic<uint32_t> g_hits_ldr_d{0};
std::atomic<uint32_t> g_hits_bti_c{0};

BigStruct24 detour_aapcs64(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    double d0, double d1, double d2, double d3,
    double d4, double d5, double d6, double d7)
{
    g_hits_aapcs64.fetch_add(1, std::memory_order_relaxed);
    BigStruct24 r = g_orig_aapcs64(a0, a1, a2, a3, a4, a5, a6, a7, d0, d1, d2, d3, d4, d5, d6, d7);
    r.a += 1000ULL;
    return r;
}

uint64_t detour_adrp(uint64_t x) {
    g_hits_adrp.fetch_add(1, std::memory_order_relaxed);
    return g_orig_adrp(x) + 1ULL;
}

uint64_t detour_adr(uint64_t x) {
    g_hits_adr.fetch_add(1, std::memory_order_relaxed);
    return g_orig_adr(x) ^ 0xFFULL;
}

// Note: `_asm_fn_b_eq_stolen` relies on live `NZCV` flags set by `_asm_call_b_eq` BEFORE entry!
// Jumping directly from stub to `orig_trampoline` (when detour itself is the trampoline or minimal asm)
// tests live NZCV flag preservation across entry stub + relocated `B.EQ`!
// Here we also test a C++ detour on `CBZ`/`CBNZ`/`TBNZ`, AND an assembly flag-preserving detour on `B.EQ`!
extern "C" void* g_b_eq_orig_ptr = nullptr;
extern "C" uint64_t g_b_eq_detour_hits = 0;
extern "C" uint64_t asm_detour_b_eq(uint64_t a, uint64_t b);
__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl _asm_detour_b_eq\n"
    "_asm_detour_b_eq:\n"
    "    mrs  x12, nzcv\n"
    "    adrp x13, _g_b_eq_detour_hits@PAGE\n"
    "    ldr  x14, [x13, _g_b_eq_detour_hits@PAGEOFF]\n"
    "    add  x14, x14, #1\n"
    "    str  x14, [x13, _g_b_eq_detour_hits@PAGEOFF]\n"
    "    adrp x13, _g_b_eq_orig_ptr@PAGE\n"
    "    ldr  x13, [x13, _g_b_eq_orig_ptr@PAGEOFF]\n"
    "    msr  nzcv, x12\n"
    "    br   x13\n"
);

// Similarly `_asm_fn_bl_stolen` uses `X15` for outer return; preserve `X15` in an asm detour wrapper:
extern "C" void* g_bl_orig_ptr = nullptr;
extern "C" uint64_t g_bl_detour_hits = 0;
extern "C" uint64_t asm_detour_bl(uint64_t x);
__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl _asm_detour_bl\n"
    "_asm_detour_bl:\n"
    "    adrp x13, _g_bl_detour_hits@PAGE\n"
    "    ldr  x14, [x13, _g_bl_detour_hits@PAGEOFF]\n"
    "    add  x14, x14, #1\n"
    "    str  x14, [x13, _g_bl_detour_hits@PAGEOFF]\n"
    "    adrp x13, _g_bl_orig_ptr@PAGE\n"
    "    ldr  x13, [x13, _g_bl_orig_ptr@PAGEOFF]\n"
    "    br   x13\n"
);

uint64_t detour_cbz(uint64_t x) {
    g_hits_cbz.fetch_add(1, std::memory_order_relaxed);
    return g_orig_cbz(x) + 10000ULL;
}

uint32_t detour_cbnz_w(uint32_t x) {
    g_hits_cbnz_w.fetch_add(1, std::memory_order_relaxed);
    return g_orig_cbnz_w(x) + 1000u;
}

uint64_t detour_tbnz37(uint64_t x) {
    g_hits_tbnz37.fetch_add(1, std::memory_order_relaxed);
    return g_orig_tbnz37(x) + 500ULL;
}

uint64_t detour_b_uncond(uint64_t x) {
    g_hits_b_uncond.fetch_add(1, std::memory_order_relaxed);
    return g_orig_b_uncond(x) * 2ULL;
}

uint64_t detour_ldr_x(uint64_t x) {
    g_hits_ldr_x.fetch_add(1, std::memory_order_relaxed);
    return g_orig_ldr_x(x) + 9ULL;
}

double detour_ldr_d(double x) {
    g_hits_ldr_d.fetch_add(1, std::memory_order_relaxed);
    return g_orig_ldr_d(x) + 0.25;
}

uint64_t detour_bti_c(uint64_t x) {
    g_hits_bti_c.fetch_add(1, std::memory_order_relaxed);
    return g_orig_bti_c(x) + 2ULL;
}

static void read_sig12(const void* fn_ptr, uint8_t out_sig[12]) {
    std::memcpy(out_sig, fn_ptr, 12);
}

static void test_same_page_multihook_and_relocator() {
    using namespace mts::mac;

    uintptr_t exe_base = 0;
    uint8_t exe_uuid[16] = {};
    const char* exe_path = nullptr;
    TEST_CHECK(mac_find_main_executable(&exe_base, exe_uuid, &exe_path),
               "mac_find_main_executable must locate MH_EXECUTE");
    TEST_CHECK(exe_base != 0 && (exe_base & 0x3FFFULL) == 0,
               "exe_base=0x%llx must be 16 KiB aligned", static_cast<unsigned long long>(exe_base));
    TEST_CHECK(std::memcmp(exe_uuid, kStellarisV462Arm64Uuid, 16) != 0,
               "unit-test binary LC_UUID must not match Stellaris v4.6.2");

    mac_hook_init(exe_base, nullptr);

    // Verify our 12 target functions reside on the SAME 16 KiB (`0x4000`) `__TEXT,__text` page
    // (or at least >=10 on the exact same 16 KiB page if aligned block crossed once).
    const uintptr_t p_first = reinterpret_cast<uintptr_t>(&asm_fn_aapcs64_full) & ~uintptr_t(0x3FFFULL);
    const uintptr_t p_last  = reinterpret_cast<uintptr_t>(&asm_fn_bti_c) & ~uintptr_t(0x3FFFULL);
    TEST_CHECK(p_first == p_last,
               "all 12 test functions must share one 16 KiB page (0x%llx vs 0x%llx)",
               static_cast<unsigned long long>(p_first),
               static_cast<unsigned long long>(p_last));

    // Verify pre-hook baseline outputs
    {
        const BigStruct24 pre = asm_fn_aapcs64_full(1, 2, 3, 4, 10, 20, 30, 40,
                                                    1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0);
        TEST_CHECK(pre.a == 10 && pre.b == 100 && pre.c == 36,
                   "pre-hook AAPCS64 sret mismatch (%llu, %llu, %llu)",
                   static_cast<unsigned long long>(pre.a),
                   static_cast<unsigned long long>(pre.b),
                   static_cast<unsigned long long>(pre.c));
        TEST_CHECK(asm_fn_adrp_magic(5) == 0x112233445566778DULL, "pre-hook ADRP mismatch");
        TEST_CHECK(asm_fn_adr_const(0xFFULL) == (0xCAFEBABE12345678ULL ^ 0xFFULL), "pre-hook ADR mismatch");
        TEST_CHECK(asm_call_b_eq(7, 7) == 111 && asm_call_b_eq(7, 8) == 222, "pre-hook B.EQ mismatch");
        TEST_CHECK(asm_fn_cbz(0) == 999 && asm_fn_cbz(15) == 65, "pre-hook CBZ mismatch");
        TEST_CHECK(asm_fn_cbnz_w(0) == 77 && asm_fn_cbnz_w(25) == 35, "pre-hook CBNZ mismatch");
        TEST_CHECK(asm_fn_tbnz37(0) == 12 && asm_fn_tbnz37(1ULL << 37) == 34, "pre-hook TBNZ mismatch");
        TEST_CHECK(asm_call_bl_stolen(11) == 222, "pre-hook BL mismatch");
        TEST_CHECK(asm_fn_b_uncond(9) == 330, "pre-hook B mismatch");
        TEST_CHECK(asm_fn_ldr_lit_x(2) == 0x010203040506070AULL, "pre-hook LDR Xt literal mismatch");
        TEST_CHECK(std::fabs(asm_fn_ldr_lit_d(3.5) - 16.0) < 1e-9, "pre-hook LDR Dt literal mismatch");
        TEST_CHECK(asm_fn_bti_c(12) == 100, "pre-hook BTI c mismatch");
    }

    // Capture original 12-byte prologues so we can verify byte-exact restoration after unhook.
    struct HookTargetSnap {
        const char* name;
        uintptr_t   addr;
        uint8_t     sig[12];
        void*       detour;
        void**      orig_out;
    };

    HookTargetSnap targets[] = {
        {"aapcs64_full", reinterpret_cast<uintptr_t>(&asm_fn_aapcs64_full), {}, reinterpret_cast<void*>(&detour_aapcs64),  reinterpret_cast<void**>(&g_orig_aapcs64)},
        {"adrp_magic",   reinterpret_cast<uintptr_t>(&asm_fn_adrp_magic),   {}, reinterpret_cast<void*>(&detour_adrp),     reinterpret_cast<void**>(&g_orig_adrp)},
        {"adr_const",    reinterpret_cast<uintptr_t>(&asm_fn_adr_const),    {}, reinterpret_cast<void*>(&detour_adr),      reinterpret_cast<void**>(&g_orig_adr)},
        {"b_eq_stolen",  reinterpret_cast<uintptr_t>(&asm_fn_b_eq_stolen),  {}, reinterpret_cast<void*>(&asm_detour_b_eq), &g_b_eq_orig_ptr},
        {"cbz_x0",       reinterpret_cast<uintptr_t>(&asm_fn_cbz),          {}, reinterpret_cast<void*>(&detour_cbz),      reinterpret_cast<void**>(&g_orig_cbz)},
        {"cbnz_w0",      reinterpret_cast<uintptr_t>(&asm_fn_cbnz_w),       {}, reinterpret_cast<void*>(&detour_cbnz_w),   reinterpret_cast<void**>(&g_orig_cbnz_w)},
        {"tbnz_x0_37",   reinterpret_cast<uintptr_t>(&asm_fn_tbnz37),       {}, reinterpret_cast<void*>(&detour_tbnz37),   reinterpret_cast<void**>(&g_orig_tbnz37)},
        {"bl_stolen",    reinterpret_cast<uintptr_t>(&asm_fn_bl_stolen),    {}, reinterpret_cast<void*>(&asm_detour_bl),   &g_bl_orig_ptr},
        {"b_uncond",     reinterpret_cast<uintptr_t>(&asm_fn_b_uncond),     {}, reinterpret_cast<void*>(&detour_b_uncond), reinterpret_cast<void**>(&g_orig_b_uncond)},
        {"ldr_lit_x",    reinterpret_cast<uintptr_t>(&asm_fn_ldr_lit_x),    {}, reinterpret_cast<void*>(&detour_ldr_x),    reinterpret_cast<void**>(&g_orig_ldr_x)},
        {"ldr_lit_d",    reinterpret_cast<uintptr_t>(&asm_fn_ldr_lit_d),    {}, reinterpret_cast<void*>(&detour_ldr_d),    reinterpret_cast<void**>(&g_orig_ldr_d)},
        {"bti_c",        reinterpret_cast<uintptr_t>(&asm_fn_bti_c),        {}, reinterpret_cast<void*>(&detour_bti_c),    reinterpret_cast<void**>(&g_orig_bti_c)},
    };

    for (auto& t : targets) {
        read_sig12(reinterpret_cast<const void*>(t.addr), t.sig);
    }

    // Reject signature mismatch BEFORE installing valid hooks
    {
        uint8_t bad_sig[12];
        std::memcpy(bad_sig, targets[0].sig, 12);
        bad_sig[11] ^= 0x01u;
        void* dummy_orig = nullptr;
        const MacHookStatus st = mac_install_detour_ex(
            "bad_sig_test",
            targets[0].addr,
            bad_sig,
            targets[0].detour,
            &dummy_orig);
        TEST_CHECK(st == MacHookStatus::SignatureMismatch && dummy_orig == nullptr,
                   "expected SignatureMismatch, got %s", mac_hook_status_str(st));
    }

    // Reject unaligned address
    {
        void* dummy_orig = nullptr;
        const MacHookStatus st = mac_install_detour_ex(
            "unaligned_test",
            targets[0].addr + 2,
            nullptr,
            targets[0].detour,
            &dummy_orig);
        TEST_CHECK(st == MacHookStatus::UnalignedAddress,
                   "expected UnalignedAddress, got %s", mac_hook_status_str(st));
    }

    // Reject `RET`, `BR X0`, and `PACIASP` stolen instructions
    {
        uint8_t sig_ret[12], sig_br[12], sig_pac[12];
        read_sig12(reinterpret_cast<const void*>(&asm_fn_bad_ret), sig_ret);
        read_sig12(reinterpret_cast<const void*>(&asm_fn_bad_br), sig_br);
        read_sig12(reinterpret_cast<const void*>(&asm_fn_bad_paciasp), sig_pac);
        void* dummy_orig = nullptr;

        TEST_CHECK(mac_install_detour_ex("bad_ret", reinterpret_cast<uintptr_t>(&asm_fn_bad_ret), sig_ret,
                                         reinterpret_cast<void*>(&detour_adrp), &dummy_orig) == MacHookStatus::UnsupportedStolenInsn,
                   "RET stolen instruction must be rejected");
        TEST_CHECK(mac_install_detour_ex("bad_br", reinterpret_cast<uintptr_t>(&asm_fn_bad_br), sig_br,
                                         reinterpret_cast<void*>(&detour_adrp), &dummy_orig) == MacHookStatus::UnsupportedStolenInsn,
                   "BR stolen instruction must be rejected");
        TEST_CHECK(mac_install_detour_ex("bad_paciasp", reinterpret_cast<uintptr_t>(&asm_fn_bad_paciasp), sig_pac,
                                         reinterpret_cast<void*>(&detour_adrp), &dummy_orig) == MacHookStatus::UnsupportedStolenInsn,
                   "PACIASP stolen instruction must be rejected");
    }

    // Install all 12 valid hooks onto the SAME 16 KiB `__TEXT,__text` page!
    for (auto& t : targets) {
        const MacHookStatus st = mac_install_detour_ex(t.name, t.addr, t.sig, t.detour, t.orig_out);
        TEST_CHECK(st == MacHookStatus::Ok && *(t.orig_out) != nullptr,
                   "hook '%s' failed with %s", t.name, mac_hook_status_str(st));
    }

    // Reject double-hook on exact same target AND overlapping byte patch
    {
        void* dummy_orig = nullptr;
        TEST_CHECK(mac_install_detour_ex("dup_hook", targets[0].addr, nullptr, targets[0].detour, &dummy_orig) == MacHookStatus::AlreadyHooked,
                   "double-hook must fail with AlreadyHooked");
        const uint8_t nop_bytes[4] = {0x1F, 0x20, 0x03, 0xD5};
        TEST_CHECK(mac_apply_patch_ex("overlap_patch", targets[0].addr + 2, nullptr, nop_bytes, 4) == MacHookStatus::RangeOverlap,
                   "overlapping patch must fail with RangeOverlap");
    }

    // Execute ALL 12 simultaneously active hooks on the same 16 KiB page!
    {
        const BigStruct24 post = asm_fn_aapcs64_full(1, 2, 3, 4, 10, 20, 30, 40,
                                                     1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0);
        TEST_CHECK(post.a == 1010 && post.b == 100 && post.c == 36 && g_hits_aapcs64.load() == 1,
                   "hooked AAPCS64 sret+FP failed (%llu, %llu, %llu, hits=%u)",
                   static_cast<unsigned long long>(post.a),
                   static_cast<unsigned long long>(post.b),
                   static_cast<unsigned long long>(post.c),
                   g_hits_aapcs64.load());

        TEST_CHECK(asm_fn_adrp_magic(5) == 0x112233445566778EULL && g_hits_adrp.load() == 1,
                   "hooked ADRP relocation failed");

        TEST_CHECK(asm_fn_adr_const(0x00ULL) == (0xCAFEBABE12345678ULL ^ 0xFFULL) && g_hits_adr.load() == 1,
                   "hooked ADR relocation failed");

        TEST_CHECK(asm_call_b_eq(42, 42) == 111 && asm_call_b_eq(42, 43) == 222 && g_b_eq_detour_hits == 2,
                   "hooked B.EQ relocation failed (hits=%llu)",
                   static_cast<unsigned long long>(g_b_eq_detour_hits));

        TEST_CHECK(asm_fn_cbz(0) == 10999 && asm_fn_cbz(15) == 10065 && g_hits_cbz.load() == 2,
                   "hooked CBZ relocation failed");

        TEST_CHECK(asm_fn_cbnz_w(0) == 1077 && asm_fn_cbnz_w(25) == 1035 && g_hits_cbnz_w.load() == 2,
                   "hooked CBNZ W0 relocation failed");

        TEST_CHECK(asm_fn_tbnz37(0) == 512 && asm_fn_tbnz37(1ULL << 37) == 534 && g_hits_tbnz37.load() == 2,
                   "hooked TBNZ #37 relocation failed");

        g_mac_bl_observed_lr = 0;
        const uint64_t bl_res = asm_call_bl_stolen(11);
        const uintptr_t expected_bl_lr = reinterpret_cast<uintptr_t>(&asm_fn_bl_stolen) + 4ULL;
        TEST_CHECK(bl_res == 222 && g_bl_detour_hits == 1 && g_mac_bl_observed_lr == expected_bl_lr,
                   "hooked BL relocation failed (res=%llu hits=%llu lr=0x%llx exp=0x%llx)",
                   static_cast<unsigned long long>(bl_res),
                   static_cast<unsigned long long>(g_bl_detour_hits),
                   static_cast<unsigned long long>(g_mac_bl_observed_lr),
                   static_cast<unsigned long long>(expected_bl_lr));

        TEST_CHECK(asm_fn_b_uncond(9) == 660 && g_hits_b_uncond.load() == 1,
                   "hooked unconditional B relocation failed");

        TEST_CHECK(asm_fn_ldr_lit_x(2) == (0x010203040506070AULL + 9ULL) && g_hits_ldr_x.load() == 1,
                   "hooked LDR Xt literal relocation failed");

        TEST_CHECK(std::fabs(asm_fn_ldr_lit_d(3.5) - 16.25) < 1e-9 && g_hits_ldr_d.load() == 1,
                   "hooked LDR Dt literal relocation failed");

        TEST_CHECK(asm_fn_bti_c(12) == 102 && g_hits_bti_c.load() == 1,
                   "hooked BTI c relocation failed");
    }

    const MacHookStats active_stats = mac_hook_get_stats();
    TEST_CHECK(active_stats.detours_active == 12 && active_stats.slabs_allocated >= 1,
               "expected 12 active detours, got %u", active_stats.detours_active);

    // Clean unhook of all 12 detours and verify byte-for-byte original prologues + execution
    mac_uninstall_all_hooks();

    const MacHookStats cleared_stats = mac_hook_get_stats();
    TEST_CHECK(cleared_stats.detours_active == 0 && cleared_stats.patches_active == 0,
               "expected 0 active hooks after mac_uninstall_all_hooks");

    for (const auto& t : targets) {
        TEST_CHECK(std::memcmp(reinterpret_cast<const void*>(t.addr), t.sig, 12) == 0,
                   "original 12 bytes not restored for '%s'", t.name);
    }

    // Re-run unhooked functions to verify I-cache coherence & restored execution
    const uint32_t prev_adrp_hits = g_hits_adrp.load();
    TEST_CHECK(asm_fn_adrp_magic(5) == 0x112233445566778DULL && g_hits_adrp.load() == prev_adrp_hits,
               "unhooked ADRP function still entered detour or returned wrong value");
    TEST_CHECK(asm_call_b_eq(9, 9) == 111 && asm_call_b_eq(9, 1) == 222,
               "unhooked B.EQ function returned wrong value");
}

static void test_cross_page_boundary_patch() {
    using namespace mts::mac;

    // Allocate 2 contiguous 16 KiB RX pages (32 KiB total) and apply an 8-byte patch across `+0x3FFC..+0x4004`.
    mach_vm_address_t two_pages = 0;
    const kern_return_t kr = mach_vm_allocate(mach_task_self(), &two_pages, 2 * kApplePageSize, VM_FLAGS_ANYWHERE);
    TEST_CHECK(kr == KERN_SUCCESS && two_pages != 0, "failed to allocate 32 KiB test region");
    if (kr != KERN_SUCCESS || two_pages == 0) return;

    const uint8_t init_pattern[8]  = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
    const uint8_t patch_pattern[8] = {0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18};
    const uintptr_t boundary_addr  = static_cast<uintptr_t>(two_pages) + kApplePageSize - 4ULL;

    std::memset(reinterpret_cast<void*>(two_pages), 0x1F, 2 * kApplePageSize);
    std::memcpy(reinterpret_cast<void*>(boundary_addr), init_pattern, sizeof(init_pattern));

    TEST_CHECK(mach_vm_protect(mach_task_self(), two_pages, 2 * kApplePageSize, FALSE,
                               VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS,
               "mach_vm_protect RX on 32 KiB test region failed");

    TEST_CHECK(mac_apply_patch("cross_16k_patch", boundary_addr, init_pattern, patch_pattern, sizeof(patch_pattern)),
               "cross-page 16 KiB boundary mac_apply_patch failed");
    TEST_CHECK(std::memcmp(reinterpret_cast<const void*>(boundary_addr), patch_pattern, sizeof(patch_pattern)) == 0,
               "cross-page patched bytes mismatch");

    TEST_CHECK(mac_uninstall_hook(boundary_addr), "mac_uninstall_hook on cross-page patch failed");
    TEST_CHECK(std::memcmp(reinterpret_cast<const void*>(boundary_addr), init_pattern, sizeof(init_pattern)) == 0,
               "cross-page restored bytes mismatch");

    mach_vm_deallocate(mach_task_self(), two_pages, 2 * kApplePageSize);
}

static void test_hook_tx_rollback_and_context_compat() {
    using namespace mts::mac;

    // Verify 5-field legacy aggregate init keeps `uninstall_hook == nullptr` and explicit assignment works.
    MacContext legacy_ctx{0, {}, nullptr, &mac_install_detour, &mac_apply_patch};
    TEST_CHECK(legacy_ctx.uninstall_hook == nullptr, "legacy 5-field MacContext aggregate init must default uninstall_hook to nullptr");
    MacContext full_ctx{0, {}, nullptr, &mac_install_detour, &mac_apply_patch, &mac_uninstall_hook};
    TEST_CHECK(full_ctx.uninstall_hook == &mac_uninstall_hook, "6-field MacContext aggregate init must set uninstall_hook");

    // Pre-TX baseline detour on `asm_fn_adrp_magic` (must survive TX rollback!)
    uint8_t sig_adrp[12] = {}, sig_adr[12] = {}, sig_cbz[12] = {};
    read_sig12(reinterpret_cast<const void*>(&asm_fn_adrp_magic), sig_adrp);
    read_sig12(reinterpret_cast<const void*>(&asm_fn_adr_const),  sig_adr);
    read_sig12(reinterpret_cast<const void*>(&asm_fn_cbz),        sig_cbz);

    g_orig_adrp = nullptr;
    TEST_CHECK(mac_install_detour("tx_pre_adrp",
                                  reinterpret_cast<uintptr_t>(&asm_fn_adrp_magic),
                                  sig_adrp,
                                  reinterpret_cast<void*>(&detour_adrp),
                                  reinterpret_cast<void**>(&g_orig_adrp)),
               "pre-TX detour on asm_fn_adrp_magic failed");

    mach_vm_address_t patch_page = 0;
    const kern_return_t kr = mach_vm_allocate(mach_task_self(), &patch_page, kApplePageSize, VM_FLAGS_ANYWHERE);
    TEST_CHECK(kr == KERN_SUCCESS && patch_page != 0, "failed to allocate 16 KiB RX test page for TX patch");
    if (kr != KERN_SUCCESS || patch_page == 0) {
        mac_uninstall_all_hooks();
        return;
    }

    const uint8_t orig_patch[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    const uint8_t new_patch[8]  = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02};
    std::memcpy(reinterpret_cast<void*>(patch_page), orig_patch, sizeof(orig_patch));
    TEST_CHECK(mach_vm_protect(mach_task_self(), patch_page, kApplePageSize, FALSE,
                               VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS,
               "mach_vm_protect RX on TX patch page failed");

    const MacHookTxMark mark = mac_hook_tx_begin();
    TEST_CHECK(mark.detour_mark == 1 && mark.patch_mark == 0,
               "expected TX mark (1, 0), got (%u, %u)", mark.detour_mark, mark.patch_mark);

    g_orig_adr = nullptr;
    g_orig_cbz = nullptr;
    TEST_CHECK(mac_install_detour("tx_adr",
                                  reinterpret_cast<uintptr_t>(&asm_fn_adr_const),
                                  sig_adr,
                                  reinterpret_cast<void*>(&detour_adr),
                                  reinterpret_cast<void**>(&g_orig_adr)) &&
               mac_apply_patch("tx_patch",
                               static_cast<uintptr_t>(patch_page),
                               orig_patch,
                               new_patch,
                               sizeof(new_patch)) &&
               mac_install_detour("tx_cbz",
                                  reinterpret_cast<uintptr_t>(&asm_fn_cbz),
                                  sig_cbz,
                                  reinterpret_cast<void*>(&detour_cbz),
                                  reinterpret_cast<void**>(&g_orig_cbz)),
               "installing mixed detours and patch inside TX failed");

    TEST_CHECK(asm_fn_adr_const(0x00ULL) == (0xCAFEBABE12345678ULL ^ 0xFFULL) &&
               asm_fn_cbz(0) == 10999 &&
               std::memcmp(reinterpret_cast<const void*>(patch_page), new_patch, sizeof(new_patch)) == 0,
               "mixed TX detours/patch did not take effect");

    // Roll back only hooks/patches installed after `mark`
    mac_hook_tx_rollback(mark);

    const MacHookStats post_rb = mac_hook_get_stats();
    TEST_CHECK(post_rb.detours_active == 1 && post_rb.patches_active == 0,
               "expected 1 active detour and 0 patches after TX rollback, got (%u, %u)",
               post_rb.detours_active, post_rb.patches_active);
    TEST_CHECK(std::memcmp(reinterpret_cast<const void*>(&asm_fn_adr_const), sig_adr, 12) == 0 &&
               std::memcmp(reinterpret_cast<const void*>(&asm_fn_cbz), sig_cbz, 12) == 0 &&
               std::memcmp(reinterpret_cast<const void*>(patch_page), orig_patch, sizeof(orig_patch)) == 0,
               "original bytes not restored by mac_hook_tx_rollback");
    TEST_CHECK(asm_fn_adr_const(0xFFULL) == (0xCAFEBABE12345678ULL ^ 0xFFULL) &&
               asm_fn_cbz(0) == 999 &&
               asm_fn_adrp_magic(5) == 0x112233445566778EULL,
               "post-rollback execution mismatch (rolled-back or pre-TX hook broken)");

    // Verify rolled-back targets can be re-installed cleanly and uninstalled via `full_ctx.uninstall_hook`
    g_orig_cbz = nullptr;
    TEST_CHECK(mac_install_detour("tx_cbz_reinstall",
                                  reinterpret_cast<uintptr_t>(&asm_fn_cbz),
                                  sig_cbz,
                                  reinterpret_cast<void*>(&detour_cbz),
                                  reinterpret_cast<void**>(&g_orig_cbz)) &&
               asm_fn_cbz(0) == 10999,
               "re-installing rolled-back detour failed");
    TEST_CHECK(full_ctx.uninstall_hook(reinterpret_cast<uintptr_t>(&asm_fn_cbz)) &&
               asm_fn_cbz(0) == 999,
               "MacContext::uninstall_hook failed to restore detour");

    mac_uninstall_all_hooks();
    mach_vm_deallocate(mach_task_self(), patch_page, kApplePageSize);
}

static void test_macho_uuid_gate() {
    using namespace mts::mac;

    struct FakeMachO {
        struct mach_header_64 hdr;
        struct uuid_command   uuid_cmd;
    };

    FakeMachO good{};
    good.hdr.magic      = MH_MAGIC_64;
    good.hdr.cputype    = CPU_TYPE_ARM64;
    good.hdr.filetype   = MH_EXECUTE;
    good.hdr.ncmds      = 1;
    good.hdr.sizeofcmds = sizeof(struct uuid_command);
    good.uuid_cmd.cmd     = LC_UUID;
    good.uuid_cmd.cmdsize = sizeof(struct uuid_command);
    std::memcpy(good.uuid_cmd.uuid, kStellarisV462Arm64Uuid, 16);

    uint8_t extracted[16] = {};
    TEST_CHECK(mac_extract_macho_uuid(&good, extracted) &&
               std::memcmp(extracted, kStellarisV462Arm64Uuid, 16) == 0,
               "valid Stellaris v4.6.2 LC_UUID extraction failed");

    char formatted[37] = {};
    mac_format_uuid(extracted, formatted);
    TEST_CHECK(std::strcmp(formatted, "7187791D-5227-3B7C-A4D1-E39760ED1DA2") == 0,
               "UUID formatting mismatch: got %s", formatted);

    // Truncated `sizeofcmds` must fail safely
    FakeMachO truncated = good;
    truncated.hdr.sizeofcmds = 8;
    TEST_CHECK(!mac_extract_macho_uuid(&truncated, extracted),
               "truncated sizeofcmds must be rejected");

    // Wrong magic must fail safely
    FakeMachO bad_magic = good;
    bad_magic.hdr.magic = 0xDEADBEEFu;
    TEST_CHECK(!mac_extract_macho_uuid(&bad_magic, extracted),
               "wrong Mach-O magic must be rejected");
}

static void test_topology_and_timer() {
    using namespace mts::mac;

    const MacCpuTopology topo = mac_detect_topology();
    std::printf("[INFO] Topology: total=%u p_cores=%u e_cores=%u p_l2=%llu B cntfrq=%llu Hz\n",
                topo.total_cores,
                topo.p_cores,
                topo.e_cores,
                static_cast<unsigned long long>(topo.p_l2_bytes),
                static_cast<unsigned long long>(topo.cntfrq_hz));

    TEST_CHECK(topo.total_cores >= 1 && topo.p_cores >= 1,
               "invalid core counts total=%u p=%u", topo.total_cores, topo.p_cores);
    TEST_CHECK(topo.total_cores >= topo.p_cores + topo.e_cores,
               "total_cores (%u) < p_cores (%u) + e_cores (%u)",
               topo.total_cores, topo.p_cores, topo.e_cores);
    TEST_CHECK(topo.p_l2_bytes >= (1ULL << 20),
               "unexpectedly small P-cluster L2 size: %llu",
               static_cast<unsigned long long>(topo.p_l2_bytes));
    TEST_CHECK(topo.cntfrq_hz >= 1000000ULL,
               "unexpected cntfrq_el0: %llu",
               static_cast<unsigned long long>(topo.cntfrq_hz));

    const uint64_t t0 = mac_read_cntvct();
    usleep(1000);
    const uint64_t t1 = mac_read_cntvct();
    TEST_CHECK(t1 > t0 && mac_ticks_to_us(t1 - t0, topo.cntfrq_hz) >= 500ULL,
               "cntvct_el0 failed monotonic advance (%llu -> %llu)",
               static_cast<unsigned long long>(t0),
               static_cast<unsigned long long>(t1));
}

static void test_ini_env_var_wins_and_logger() {
    using namespace mts::mac;

    ::setenv("MTS_TEST_ENV_WINS", "kept_from_env", 1);
    ::unsetenv("MTS_TEST_FROM_INI");
    ::unsetenv("MTS_TEST_DUP_KEY");
    ::unsetenv("MTS_TEST_BOOL_ON");
    ::unsetenv("MTS_TEST_INT_VAL");
    ::unsetenv("OTHER_IGNORED_KEY");

    char ini_path[256] = {};
    std::snprintf(ini_path, sizeof(ini_path), "/tmp/mts_test_ini_%d.ini", static_cast<int>(::getpid()));

    const char* ini_text =
        "\xEF\xBB\xBF# UTF-8 BOM + comment header\n"
        "[general]\n"
        "MTS_TEST_ENV_WINS = overridden_by_ini ; MUST NOT WIN\n"
        "MTS_TEST_FROM_INI = \"hello_apple_silicon\" # quoted value\n"
        "MTS_TEST_DUP_KEY  = first_val\n"
        "mts_test_dup_key  = second_val # case-insensitive later line overrides within INI\n"
        "MTS_TEST_BOOL_ON  = on\n"
        "MTS_TEST_INT_VAL  = 15\n"
        "OTHER_IGNORED_KEY = 999\n";

    {
        FILE* f = std::fopen(ini_path, "wb");
        TEST_CHECK(f != nullptr, "failed to create temp ini %s", ini_path);
        if (f) {
            std::fwrite(ini_text, 1, std::strlen(ini_text), f);
            std::fclose(f);
        }
    }

    ::setenv("MTS_CONFIG_PATH", ini_path, 1);
    const MacIniLoadResult res = mac_config_load_default_ini(nullptr);
    ::unsetenv("MTS_CONFIG_PATH");
    ::unlink(ini_path);

    TEST_CHECK(res.found && res.keys_loaded == 4 && res.keys_skipped_env == 1 && res.keys_ignored == 1,
               "INI stats mismatch: found=%d loaded=%u skipped=%u ignored=%u",
               res.found ? 1 : 0, res.keys_loaded, res.keys_skipped_env, res.keys_ignored);
    TEST_CHECK(std::strcmp(std::getenv("MTS_TEST_ENV_WINS"), "kept_from_env") == 0,
               "env-var-wins violated: got '%s'", std::getenv("MTS_TEST_ENV_WINS"));
    TEST_CHECK(std::getenv("MTS_TEST_FROM_INI") &&
               std::strcmp(std::getenv("MTS_TEST_FROM_INI"), "hello_apple_silicon") == 0,
               "MTS_TEST_FROM_INI mismatch");
    TEST_CHECK(std::getenv("MTS_TEST_DUP_KEY") &&
               std::strcmp(std::getenv("MTS_TEST_DUP_KEY"), "second_val") == 0,
               "duplicate INI key precedence mismatch");
    TEST_CHECK(mac_env_bool("MTS_TEST_BOOL_ON", false) == true, "mac_env_bool('on') failed");
    TEST_CHECK(mac_env_int("MTS_TEST_INT_VAL", 0) == 15, "mac_env_int('15') failed");
    TEST_CHECK(std::getenv("OTHER_IGNORED_KEY") == nullptr, "non-MTS_* key must not be loaded");

    // Clean up test env vars
    ::unsetenv("MTS_TEST_ENV_WINS");
    ::unsetenv("MTS_TEST_FROM_INI");
    ::unsetenv("MTS_TEST_DUP_KEY");
    ::unsetenv("MTS_TEST_BOOL_ON");
    ::unsetenv("MTS_TEST_INT_VAL");

    // Thread-safe `MTS_MT_LOG` file logger verification
    char log_path[256] = {};
    std::snprintf(log_path, sizeof(log_path), "/tmp/mts_test_log_%d.log", static_cast<int>(::getpid()));
    ::unlink(log_path);

    ::setenv("MTS_MT_LOG", log_path, 1);
    mac_log_init();
    TEST_CHECK(mac_log_is_enabled(), "mac_log_init failed to enable file logger");

    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t) {
        workers.emplace_back([t]() {
            for (int k = 0; k < 8; ++k) {
                mts::mac::mac_log("worker=%d iter=%d msg=ok", t, k);
            }
        });
    }
    for (auto& th : workers) {
        th.join();
    }
    mac_log_shutdown();
    ::unsetenv("MTS_MT_LOG");

    FILE* lf = std::fopen(log_path, "rb");
    TEST_CHECK(lf != nullptr, "log file was not created at %s", log_path);
    if (lf) {
        char buf[8192] = {};
        const size_t n = std::fread(buf, 1, sizeof(buf) - 1, lf);
        buf[n] = '\0';
        std::fclose(lf);

        size_t line_count = 0;
        for (size_t i = 0; i < n; ++i) {
            if (buf[i] == '\n') ++line_count;
        }
        TEST_CHECK(line_count == 32 && std::strstr(buf, "[stellaris_mt ") != nullptr &&
                   std::strstr(buf, "ms tid=") != nullptr,
                   "expected 32 timestamped log lines, got %zu", line_count);
    }
    ::unlink(log_path);
}

} // namespace

int main() {
    std::printf("=== Running Stage M1A macOS arm64 Core & W^X Multi-Hook Suite ===\n");
    test_same_page_multihook_and_relocator();
    test_cross_page_boundary_patch();
    test_hook_tx_rollback_and_context_compat();
    test_macho_uuid_gate();
    test_topology_and_timer();
    test_ini_env_var_wins_and_logger();

    std::printf("=== Result: %d passed, %d failed ===\n", g_pass_count, g_fail_count);
    return (g_fail_count == 0) ? 0 : 1;
}
