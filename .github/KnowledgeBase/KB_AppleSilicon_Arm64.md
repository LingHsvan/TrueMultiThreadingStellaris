# Apple Silicon (`macos-arm64`) Architecture, W^X Hooking & ABI Contracts

`libstellaris_mt.dylib` brings `TrueMultiThreadingStellaris` natively to Apple Silicon (`macos-arm64`) for **Stellaris v4.6.2 "Corona Borealis" (`9281`)**, injected via `DYLD_INSERT_LIBRARIES` with **zero modifications or re-signing** of `stellaris.app`.

---

## 1. Mach-O Target Binary & `LC_UUID` Cryptographic Gate

Paradox ships `stellaris.app/Contents/MacOS/stellaris` as a Universal Fat Mach-O (`0xCAFEBABE`, `x86_64` + `arm64` slice at offset `54,968,320`, `57,357,624` bytes) with adhoc linker-signing (`flags=0x20002`, no Hardened Runtime and no Library Validation).

| Property | Measured Value (`arm64` Slice) | Runtime & Static Contract |
|---|---|---|
| **`LC_UUID`** | `7187791D-5227-3B7C-A4D1-E39760ED1DA2` | Exact 128-bit gate (`mts::mac::kStellarisV462Arm64Uuid` in `mt/src/macos/mac_module.h`); `0` hooks installed on mismatch |
| **`__TEXT` Segment** | `vmaddr = 0x100000000`, `vmsize = 0x03298000` | `RVA == file_offset == unslid_vmaddr - 0x100000000`; fits entirely within AArch64 `B imm26` (`±128 MiB`) |
| **`__TEXT,__text`** | `0x00008490 .. 0x02bda32c` (`45.9 MiB`) | All detour/patch RVAs checked by `mt/verify_macos.py` (`(rva & 3) == 0`, 12B prologue match, zero overlap) |
| **`__DATA,__thread_vars`** | `0x035d3020` (`46` `tlv_descriptor` entries) | Mach-O TLV descriptors (replaces Windows PE `.tls` `gs:[0x58]`) |
| **Graphics Backend** | `gfx_opengl_4.cpp` $\rightarrow$ `AppleMetalOpenGLRenderer` | OpenGL 4.1 translated onto Metal GCD command-buffer queues (`GLDContextRec::flushContext`) |

### `DYLD_INSERT_LIBRARIES` Main-Image Discovery (`mt/src/macos/mac_entry.cpp`)
- Under `DYLD_INSERT_LIBRARIES`, image index `0` in dyld is **not guaranteed** to be the main executable.
- Always iterate `0 .. _dyld_image_count() - 1` via `_dyld_get_image_header(i)` to find `header->magic == MH_MAGIC_64 && header->filetype == MH_EXECUTE`, verify `LC_UUID == mts::mac::kStellarisV462Arm64Uuid`, and resolve `exe_base = (uintptr_t)header` (treating `__TEXT` vmaddr `0x100000000` slide cleanly via `_dyld_get_image_vmaddr_slide(i)`).
- Load `stellaris_mt.ini` from the directory containing `libstellaris_mt.dylib` (resolved via `dladdr`) or `MTS_CONFIG_PATH`, preserving strict **env-var-wins** precedence (`setenv(k, v, 0)`).

---

## 2. Zero-Entitlement `16 KiB` `mach_vm_remap` W^X Hook Engine

On Apple Silicon (`kApplePageSize = 16384 = 0x4000`), `__TEXT` pages backed by a code-signed Mach-O vnode trigger **`SIGBUS`** upon execution if modified in place via `mach_vm_protect(..., VM_PROT_COPY)`.

### W^X Remap Sequence (`mt/src/macos/mac_hook.cpp`)
Works with **zero entitlements** on Darwin 25.6 (`macOS 26.7.3`):
1. Align target address to `16 KiB`: `dst_page = target_addr & ~0x3FFFULL`.
2. Allocate an anonymous `16 KiB` scratch page (`mach_vm_allocate`) and **`memcpy` from the currently mapped `dst_page`** (critical so installing multiple hooks on the same `16 KiB` page preserves prior detours/patches on that page!).
3. Write the 4-byte `B imm26` (`0x14000000 | ((delta >> 2) & 0x03FFFFFF)`) or multi-word patch into the `RW` scratch page.
4. Flip scratch protection to `VM_PROT_READ | VM_PROT_EXECUTE` (`mach_vm_protect`).
5. Atomically swap the backing VM page via:
   ```cpp
   mach_vm_remap(mach_task_self(), &dst_page, kApplePageSize, 0,
                 VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
                 mach_task_self(), tmp_page, FALSE,
                 &cur_prot, &max_prot, VM_INHERIT_NONE);
   ```
6. Call `sys_icache_invalidate((void*)target_addr, patch_len)` and deallocate `tmp_page` (for patches spanning a `16 KiB` boundary, remap both pages).

### Near Trampoline Slabs & ARM64 Stolen-Instruction Relocation
- Because `__TEXT` is only `50.6 MiB`, allocate `16 KiB` trampoline slabs within `+56 MiB .. +120 MiB` of `exe_base` (`VM_FLAGS_FIXED`), keeping every `B imm26` well within `±128 MiB`.
- Every detour steals **1 single 4-byte instruction** at `target_addr` and jumps to a near slab stub (`LDR X16, #8; BR X16; .quad detour_fn`).
- **Stolen-Instruction Rules** (verified both at runtime in `mac_hook.cpp` and statically by `mt/verify_macos.py`):
  - **Reject**: `RET`, `RETAA`, `RETAB`, `BR*`, `BLR*`, and unhandled `PAC*` (`paciasp`, `pacibsp`, `pacia*`, etc.).
  - **Relocate into `orig_trampoline`**: `B` (`0x14`/`0x17`), `BL` (`0x94`/`0x97`), `B.cond` (`0x54`), `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, `ADR`, `ADRP` (materializing `(orig_pc & ~0xFFFULL) + imm_page` into `Xd` via `MOVZ`/`MOVK`), and PC-relative literal `LDR`.

---

## 3. `AAPCS64` vs Win64 ABI & Clang/`libc++` Layout Rules

Never transcribe Windows x64 detour signatures directly onto `arm64` without re-verifying registers and `libc++` layouts:

| ABI Feature | Windows x64 (MSVC) | macOS `arm64` (`AAPCS64`, Clang) | Porting Consequence |
|---|---|---|---|
| **Integer Args** | `RCX, RDX, R8, R9` (4 regs) + stack `[RSP+0x28]` | `X0..X7` (**8 regs**) + stack `[SP]` | Args 5–8 live in `X4..X7`, not on stack |
| **FP / SIMD Slots** | **Positional** (`arg1` double $\implies$ `XMM1` even if `arg0` in `RCX`) | **Independent** (`D0..D7` / `S0..S7` packed separately from `X0..X7`) | `fn(void* idler, double margin)` passes `idler` in **`X0`** and `margin` in **`D0`** |
| **Hidden Return Buffer (`sret`)** | Free fn: **`RCX`** (`arg0 -> RDX`); Member fn: **`RDX`** (`this=RCX`, `arg0 -> R8`) | Always **`X8`** — `X0` (`this` or `arg0`) and `X1..X7` remain **completely unshifted**! | Never add a dummy `void* out` parameter in `X0`/`X1` for C++ hooks |
| **Volatile Registers** | `RAX, RCX..R11`, `XMM0..XMM5` | `X0..X18` (`X16..X17` IP0/IP1, `X18` platform-reserved!), `V0..V7`, `V16..V31` | Assembly thunks must preserve `X0..X8`, `Q0..Q7` and never clobber `X18` |
| **C++ Structs & RTTI** | MSVC `std::vector` (`begin/end/end_cap` = 24B, different `_Alloc` / `robin_hood`), `.rdata` RTTI | Itanium `libc++` `std::vector`, `[vtable - 8]` RTTI (`__ZTS*`), distinct field offsets | Every struct offset & global address must come from `stellaris_arm64` disassembly |

---

## 4. Apple Silicon Microarchitecture: `128 B` Cachelines, LSE, `CNTVCT_EL0` & `ISB`

1. **`128 B` Cacheline Alignment (`kAppleCacheLine = 128`)**:
   - Apple Firestorm/Avalanche/Everest P-cores use `128`-byte L1D/L2 cachelines (twice x86's `64 B`).
   - All per-thread `TaskSlab` heads, ring-buffer cursors, and shared counters must use `alignas(128)` (`mts::mac::kAppleCacheLine`).
2. **Weak Memory Ordering + ARMv8.5-A LSE Atomics**:
   - Compile with `-march=armv8.5-a+lse` so `std::atomic` compiles to single-instruction LSE atomics (`LDADDAL`, `CASAL`) instead of multi-instruction LL/SC loops.
   - Always pair cross-thread publication/reads with explicit `std::memory_order_release` / `std::memory_order_acquire`.
3. **1-Cycle `CNTVCT_EL0` Hardware Timer (`24 MHz`)**:
   - Replace hot `mach_absolute_time()` calls (e.g., `CPdxTaskThread::ExecuteTask` `0x02799e30`/`0x02799eec` and `ShouldRenderMidTickQpc` `0x00973d5c`) with single-cycle `mrs %0, cntvct_el0` (`cnt / 24` $\mu$s using `mrs %0, cntfrq_el0`).
4. **Calibrated `ISB` Spin-Wait vs Apple `YIELD`**:
   - On M1/M2/M3/M4, `YIELD` executes as a ~1-cycle NOP, causing vanilla `WorkerPopOrWait` (`0x0279a100`) to fall straight into XNU `swtch_pri` (`2.89%` kernel overhead). Replace tight `YIELD` loops with calibrated `asm volatile("isb")` spin-backoff before `sched_yield()`.
5. **4× 128-Bit NEON Pipes (`<arm_neon.h>`)**:
   - Unroll ID scans 2× (`8` `uint32_t` IDs per iteration via two `vld1q_u32` + `vceqq_u32` + `vorrq_u32` + `vmaxvq_u32`) to saturate Firestorm's 4 NEON pipes.

---

## 5. Empirical Apple Silicon Anti-Regression Post-Mortems (`local_mbpm1pro`)

> [!CAUTION]
> Both rules below were discovered via live A/B profiling on Apple M1 Pro (`issue7`, `v4.6.2 arm64`) and are enforced statically by `mt/verify_macos.py`.

1. **Preserve Native Darwin `nanov2` / `_xzm_malloc` — NEVER Enable `MI_OSX_ZONE` (`mimalloc`)**:
   - Darwin `libsystem_malloc` (`nanov2` per-CPU magazine allocator) consumes only **`1.14%`** active CPU on `issue7`.
   - Enabling `mimalloc` with `MI_OSX_ZONE=1` routes every `free()` through macOS `malloc_zone` virtual ownership lookups (`mi_is_in_heap_region` + `_mi_page_malloc_zero`), degrading allocator CPU to **`4.83%`** and adding **`+400 MB` RSS**.
   - **Rule**: Keep native `libsystem_malloc` untouched (`0` `mimalloc` dependencies in `mt/src/macos/`) and eliminate heap churn at the source via Stage 8A Lazy Pop-Modifier Trees (`MTS_OPT_POPMOD=1`) and `128 B` `TaskSlab` recycling (`MTS_OPT_SCHEDULER=1`).
2. **NEVER Promote `Task_N` Workers to `QOS_CLASS_USER_INTERACTIVE` (`0x21`)**:
   - Stellaris macOS renders via `AppleMetalOpenGLRenderer`, which encodes Metal command buffers on GCD `libdispatch` workqueues (`start_wqthread`) at default / `QOS_CLASS_USER_INITIATED` (`0x19`) while the Main Thread waits synchronously in `-[_MTLCommandQueue submitCommandBuffer:]`.
   - Raising 8 `Task_N` simulation workers to `QOS_CLASS_USER_INTERACTIVE` (`0x21`) starves those Metal GCD workqueues (priority inversion, slowing `issue7` `90d` from **`70.4 s` $\rightarrow$ `127.8 s`**!).
   - **Rule**: Cap `Normal` simulation workers (`1 Main + (P - 1) Task_N`) to `hw.perflevel0.physicalcpu` (`-threads=8` on M1 Pro) at default / `QOS_CLASS_USER_INITIATED`, and offload `Task_BN` (`BelowNormal`) + audio threads to E-cores via **`QOS_CLASS_UTILITY` (`0x11`)**.
3. **Prevent `App Nap` Occlusion Throttling (`MTS_DISABLE_APP_NAP=1`)**:
   - Background or occluded macOS windows enter `App Nap`, cutting Main Thread timer/render cadence by ~`35%`. Hold an `NSProcessInfo` activity token (`NSActivityUserInitiatedAllowingIdleSystemSleep`, `0x00FFFFFFULL`) via `<objc/message.h>` and pass `-NSAppSleepDisabled YES` in `mt/dist/run_stellaris_mt_macos.command`.
4. **Eliminate `AppleMetalOpenGLRenderer` Synchronous `glBufferSubData` Flushes via Stream VBO Orphaning (`S6R8_GfxOpenGLUpdateVB` @ `0x029e98c4`)**:
   - Paradox's macOS OpenGL 4.1 backend allocates every VBO as `GL_STATIC_DRAW` (`0x88E4` at `0x029e97f4`) and updates dynamic sprite/beam/particle/UI batches via in-place `glBufferSubDataARB` from offset `0` (`0x029e9940`, the sole `glBufferSubDataARB` call site in `stellaris_arm64`), ignoring the caller's `DISCARD` flag.
   - Inside a 6,302-ship + 6,398-missile single-system 3D battle (`viewed_sys != -1`), calling `glBufferSubDataARB` ~`13,065` times/frame on in-flight buffers forces `AppleMetalOpenGLRenderer::GLDContextRec::flushResource -> flushContext -> submitCommandBuffer` on **`57.6%`** of Main Thread samples (`115.12 s` / 3 days).
   - Detouring `0x029e98c4` to orphan and upload via `glBufferDataARB(GL_ARRAY_BUFFER, total_bytes, data, GL_STREAM_DRAW /*0x88E0*/)` before delegating `num_chunks = 0` for VAO state bookkeeping cuts buffer-upload CPU from **`57.6%` $\rightarrow$ `1.7%` (`33.9x` reduction)** and accelerates 3D inside-system fleet battles by **`3.02x` (`115.12 s` $\rightarrow$ `38.17 s`)** on M1 Pro.
