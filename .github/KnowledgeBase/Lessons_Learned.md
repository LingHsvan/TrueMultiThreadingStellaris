# !!!LEARNING!!!

# Orders

- Never tag a release without clean-room `HEAD` build and live `stellaris.exe` New-Game + Late-Game-Save + `VERIFY=1` validation [5]
- Whitelist DLL detour/guard VAs alongside `[text_lo, text_hi)` when validating patched `.rdata` vtables [3]
- Verify `double` (`movsd`) vs `float` (`movss`) XMM parameter width in disassembly before writing `__fastcall` detours [3]
- Size handle-indexed arrays by `CEntityPool::max_id + 1` (`capacity`), never by active `num_sys` count [3]
- Distinguish symmetric Non-X3D Dual-CCD (`9900X`/`9950X`) from asymmetric 3D V-Cache Dual-CCD (`7950X3D`/`9950X3D`) and keep `THREAD_PRIORITY_BELOW_NORMAL` [3]
- Use L1/L2-resident Sparse Forward/Reverse CSRs (`<200 KB`) instead of `O(N^2)` APSP or `O(K^3)` portal tables [3]
- Isolate parallel C++ agent test builds with per-run `/Fo` + `/Fd` scratch folders and never place `stellaris_mt.ini` inside `mt\build\` [3]
- Capture pre-parallel state only on the initial outer entry in multi-stage `ParallelTrackerGuard` (`g_bRandomForbidden`) [2]
- Enforce a periodic 4 Hz / 2 Hz D3D11/Gfx render drain floor when minimized or `MTS_RENDER_FAST_HZ=0` [2]
- Preserve `CGui` hovered and focused widget pointers on skipped visible `MidTickRender` and fast-forward frames [2]
- Cache negative sentinels under `SRWLock` on malformed game data so fallback paths never re-enter locks per query [2]
- Keep Windows `.bat` files strictly 7-bit ASCII + `CRLF` to prevent `CP936` `cmd.exe` quote and line-break corruption [2]
- Trigger `S6R7` smooth-interaction tick budgeting only on active camera zoom/pan or galaxy/system transitions [1]
- Shield the Main Thread from stealing `sorted_arr[0]` under LPT during interactive `tpt==1` `MidTickRender` windows [1]
- Offset detours `+5` past `test rcx, rcx; je short` prologues when `.pdata` encloses the post-check instruction [1]
- Demand-commit `mimalloc` v2.2.7 `32 MiB` segments (`eager_commit=0`, `purge_decommits=1`, `abandoned_page_purge=1`) and keep static PE `.tls` `< 8 KB/thread` [1]

# Refinements

## Never tag a release without clean-room `HEAD` build and live `stellaris.exe` New-Game + Late-Game-Save + `VERIFY=1` validation

Passing synthetic unit tests and `mt/verify_all.py` proves instruction encoding and local algorithmic invariants, but cannot catch cross-module runtime interactions inside `stellaris.exe` (such as `.rdata` vtable patches interacting with nested triggers across `.text` boundaries, D3D11 command-queue staging accumulation while minimized, or sparse `CEntityPool` slot indices in real late-game saves). Every release must follow `.github/Guidelines/PreRelease_Verification_Gate.md`: clean `git worktree` build of `HEAD`, `verify_all.py` (`0` errors), all standalone test suites, and live `stellaris.exe` New-Game + Late-Game-Save + `MTS_*_VERIFY=1` (`0` mismatches, `0` false sanitizations, `0` new `error.log` warnings).

## Whitelist DLL detour/guard VAs alongside `[text_lo, text_hi)` when validating patched `.rdata` vtables

In `mt/src/opt_s4_ai.cpp` (`CCompositeTrigger::CheckSynchronized` UAF-child guard), we patch slot `25` (`CheckSynchronized`) of composite trigger vtables (`AND`, `OR`, `NAND`, `NOR`) in `stellaris.exe`'s `.rdata` so they invoke `hk_composite_check_synchronized` inside `version.dll`. When an outer `OR` trigger contains a nested `AND` child trigger, `child->vtable[25]` now equals `&hk_composite_check_synchronized` (an address in `version.dll`'s `.text`), NOT an address in `stellaris.exe`'s `[text_lo, text_hi)`. Checking `vq[25] >= text_lo && vq[25] < text_hi` without `vq[25] == va_guard_sync` falsely classified every nested composite trigger as a corrupted UAF pointer! Always whitelist every DLL hook VA written into `.rdata` vtables, and test with mock executable segments separated from the DLL's address range (`test_s4_ai.cpp`).

## Verify `double` (`movsd`) vs `float` (`movss`) XMM parameter width in disassembly before writing `__fastcall` detours

In Win64 ABI, both `float` and `double` occupy `XMM0..XMM3`, but `float` uses scalar single-precision (`movss` / `subss`, low 32 bits) whereas `double` uses scalar double-precision (`movsd` / `subsd`, low 64 bits). In `ShouldRenderMidTickQpc` (`0x00a44970`, `mt/src/opt_s5_daily.cpp`), callers pass `0.001` via `movsd xmm1, [0x027a31f8]` and execute `subsd`. Typing `arg1` as `float` instead of `double` in a C++ detour corrupts `XMM1` when forwarding to `orig_should_render`. Conversely, `CMapIconManager::Update` (`0x012b60e0` in `mt/src/v314/opt_v314_render.cpp`) takes `(void*, float)` via `movss`. Always check caller/callee SSE instructions (`F2 0F` = `double`, `F3 0F` = `float`) before writing any floating-point detour typedef.

## Size handle-indexed arrays by `CEntityPool::max_id + 1` (`capacity`), never by active `num_sys` count

In Stellaris late-game or event-modified saves (e.g. a 1,000-star galaxy with `980` placed stars at `[gs + 0x544]` in v3.14 or `[gs + 0x38c]` in v4.6.2), `CGalacticObject` pool handle indices (`handle & 0xFFFF`) reach `999` (`gal_pool->max_id == 999`, matching `dist_mat_row_sz + 1 == 1000`). Sizing or range-checking BFS scratch (`tls_bfs`) against `num_sys` (`980`) rejected valid star handles `980..999` and produced `154 / 90,841` live `D1a` shadow-verifier mismatches (`mt/src/v314/opt_v314_daily.cpp`). Always derive handle table bounds from `std::max(num_sys, pool_bound)` (`max_id + 1` or `capacity`, capped safely) and validate each slot via pool entity + generation lookup.

## Distinguish symmetric Non-X3D Dual-CCD (`9900X`/`9950X`) from asymmetric 3D V-Cache Dual-CCD (`7950X3D`/`9950X3D`) and keep `THREAD_PRIORITY_BELOW_NORMAL`

`CpuTopologyInfo` (`mt/src/topology.cpp`) sets `other_ccd_mask != 0` on **all** multi-CCD Ryzen CPUs, while `is_asymmetric_vcache` is `true` **only** when L3 cache sizes differ across CCDs (`7950X3D` / `9950X3D`: 96 MB CCD0 + 32 MB CCD1). On symmetric non-X3D Dual-CCD CPUs (`5900X`, `7900X`, `9900X` `2x6C`, `9950X` `2x8C`), restricting short simulation workers or `S6Render` UI helpers to `vcache_lp_count - 1` artificially starves the game to a single 6-core or 8-core CCD! Only split/pin short simulation workers onto CCD0 by default when `is_asymmetric_vcache == true`, offload `BelowNormal` / `Long` background tasks to `other_ccd_mask` on dual-CCD systems, and keep background workers at `THREAD_PRIORITY_BELOW_NORMAL` (never `THREAD_PRIORITY_LOWEST`, which starves async border/mesh tasks awaited by `CInGameIdler`).

## Use L1/L2-resident Sparse Forward/Reverse CSRs (`<200 KB`) instead of `O(N^2)` APSP or `O(K^3)` portal tables

Precomputing per-country `O(N^2)` all-pairs bypass distance tables (`~196 MB` at 5,000 stars) or dense `O(K^3)` Floyd-Warshall portal tables fails on two fronts: (1) late-game Overlord saves routinely exceed `900+` hyper-relays, blowing past any `512`-portal cap into slow vanilla fallback; (2) multi-megabyte tables evict the entire `32 MB` L3 cache on non-X3D CPUs. Building deduplicated Forward + Reverse Sparse CSRs (`<110 KB` for 1,000 stars + 920 relays; `<250 KB` for 5,000 stars) keeps the graph inside L2 cache, enabling sub-microsecond generation-stamped Bidirectional 4-ary Heap Dijkstra / Level-BFS on cold anchors (using strict `top_fwd + top_bwd > best_dist` termination for exact `(dist, hops)` lexicographic tie-breaking) and per-thread 8-slot LRU Resumable SSSP promotion on repeated anchors (`mt/src/opt_ai.cpp`).

## Isolate parallel C++ agent test builds with per-run `/Fo` + `/Fd` scratch folders and never place `stellaris_mt.ini` inside `mt\build\`

Running multiple `cl.exe` processes concurrently into `mt\build\obj\` causes `vc140.pdb` write-lock failures (`C1041`) and mid-link `.obj` corruption. In addition, `mt/test/test_hook.cpp` calls `mts::config_load_ini_for_module(GetModuleHandleW(nullptr))` and asserts `!mod_res.found`, so any stray `stellaris_mt.ini` inside `mt\build\` fails `test_hook.exe`. Parallel agents must compile and execute single test suites via `.github/Scripts/build_isolated_test.ps1`, which isolates `/Fo`, `/Fd`, `/Fe`, and working-directory `build\` outputs in a unique `%TEMP%` directory outside `mt\build\`.

## Capture pre-parallel state only on the initial outer entry in multi-stage `ParallelTrackerGuard` (`g_bRandomForbidden`)

In `mt/src/v314/opt_v314_micro.cpp`, 5-stage `CFleetMoveManager::MicroUpdate` runs multiple parallel stages sequentially under a `ParallelTrackerGuard` that sets `g_bInParallelBlock` (`[0x0228fa64]`) to `1u` and updates `CPdxDebugTracker`'s phase mask. When Stage 1 exited via `exit_stage(false)` (keeping `*in_par_ptr == 1u` between stages) and Stage 2 called `enter(0x800u)`, unconditionally recapturing `saved_in_par = *in_par_ptr` overwrote the original `0u` with `1u`. Final `exit_stage(true)` then restored `1u` instead of `0u`, causing hundreds of `"Calling random inside forbidden area!"` errors in serial code! Multi-stage guards must track `saved_valid_` and capture baseline state **only** on the `false -> true` outer transition.

## Enforce a periodic 4 Hz / 2 Hz D3D11/Gfx render drain floor when minimized or `MTS_RENDER_FAST_HZ=0`

In `mt/src/opt_s6_render.cpp` (`S6R5b`, commit `b05e2f8`), skipping `CInGameIdler::Render` 100% while minimized or under `MTS_RENDER_FAST_HZ=0` stopped `GfxNewFrame` (`0x01ebc0c0`) and D3D11 `EndFrame` from draining per-tick staging updates queued by `CInGameIdler::Update`, leaking `~180 MB/s` (`52+ GB` WorkingSet over 6 minutes on 5,000 stars). Enforcing a `4 Hz` (`250 ms`) drain floor when minimized and a `2 Hz` (`500 ms`) drain floor when `fast_hz == 0` — while bypassing mid-tick throttling during outer drain renders — kept physical RAM completely flat (`PeakWS = 5,093 MB` across 720 days) and improved simulation throughput by `+11.7%` via `19x` fewer page faults.

## Preserve `CGui` hovered and focused widget pointers on skipped visible `MidTickRender` and fast-forward frames

In `mt/src/opt_s6_render.cpp` (`S6R3a`, Issue `#3`, commit `bb42c12`), zeroing `CGui::m_pTopHoveredElement` (`+0x180`) and `m_HoveredElements.m_nSize` (`+0x19c`) when skipping `CGui::HandleInput` on visible `MidTickRender` or fast-forward paced frames caused Stellaris's UI renderer to tear down and recreate active hover tooltips, producing severe tooltip and lock-circle popup flickering while unpaused. Only clear hover state when minimized; when visible, preserve hover/focus fields and run `HandleInput` normally on `MidTickRender` whenever `has_hover_or_focus` is true.

## Cache negative sentinels under `SRWLock` on malformed game data so fallback paths never re-enter locks per query

When building a shared snapshot (such as `CountryBypassSnapshot` in `mt/src/opt_ai.cpp`) encounters invalid/transient modded state and falls back to the original trampoline, returning `nullptr` without caching a sentinel causes all 12–16 worker threads to repeatedly miss the shared cache, acquire `AcquireSRWLockExclusive`, rescan the malformed array, and serialize the entire thread pool! Always publish an epoch-tagged negative sentinel snapshot (`invalid = true`) under the lock so subsequent queries on that tick immediately take the lock-free fallback path.

## Keep Windows `.bat` files strictly 7-bit ASCII + `CRLF` to prevent `CP936` `cmd.exe` quote and line-break corruption

Never embed UTF-8 Chinese comments or Unicode punctuation (`—`, `×`, `…`) in `.bat` files. Under Simplified Chinese Windows (`CP936` / GBK `cmd.exe`), DBCS lead-byte parsing pairs trailing UTF-8 bytes with adjacent ASCII `"`, `)`, or `\r`, corrupting line breaks and `if (...)` command blocks before execution even reaches `chcp 65001`. Enforce 100% 7-bit ASCII + `CRLF` across all `.bat` files.

## Trigger `S6R7` smooth-interaction tick budgeting only on active camera zoom/pan or galaxy/system transitions

In `mt/src/opt_s6_render.cpp` (Issue `#1`, commit `bb42c12`), triggering the `S6R7` smooth-interaction tick pacing window (`16 ms` frame budget) on *any* generic `user_input_active` event caused simple early-game mouse hover movement or pressing Spacebar to unpause to throttle simulation day speed unexpectedly. Wake full native render FPS immediately on any input event (`events->count > 0`), but engage `S6R7` tick-slice budgeting strictly on real camera movement (`cam_diff`) or Galaxy $\leftrightarrow$ System view switches (`sys_diff`).

## Shield the Main Thread from stealing `sorted_arr[0]` under LPT during interactive `tpt==1` `MidTickRender` windows

Under pure Longest-Processing-Time-First (LPT) sorting (`sorted_arr[0]` = heaviest AI empire in `CAICountry::UpdateParallel` `0x00c9a6e0`, `mt/src/opt_ai.cpp`), the already-awake Main Thread reaches the work-stealing `lock xadd` counter in `<1 us` ahead of waking worker threads and claims `sorted_arr[0]`, blocking `TryMidTickRender` (`0x002db4b0`) for the entire duration of the galaxy's largest empire! During interactive non-minimized `tpt == 1` frames, clamp task count so background workers claim the heavy batches and place 1–2 lightweight items at the head of the steal order (`compute_tpt1_interactive_order`) so any early main-thread steal finishes in `<0.1 ms` and resumes pumping `MidTickRender`.

## Offset detours `+5` past `test rcx, rcx; je short` prologues when `.pdata` encloses the post-check instruction

Static UCRT `_free_base` (`0x02220cdc` in v4.6.2; `0x01c83a20` in v3.14) starts with `48 85 C9 74 37` (`test rcx, rcx; je short +0x37`), which triggers `HookStatus::ShortBranchInPrologue` if hooked at `+0`. Verify the 5-byte null-check prefix at `+0` and install the detour at `+5` (`push rbx; sub rsp, 0x20`), keeping fast inline `free(nullptr)` untouched while maintaining `.pdata` unwind coverage and clean 5-byte stolen prologues.

## Demand-commit `mimalloc` v2.2.7 `32 MiB` segments (`eager_commit=0`, `purge_decommits=1`, `abandoned_page_purge=1`) and keep static PE `.tls` `< 8 KB/thread`

In `mt/src/opt_allocator.cpp` and `mt/src/v314/opt_v314_allocator.cpp` (Issue `#11`), `mimalloc` v2.2.7 uses `32 MiB` per-thread segments on 64-bit (`MI_SEGMENT_SIZE = 32 MiB`). Setting `eager_commit=1` (`eager_commit_delay=0`) across `135+` game, PhysFS mod-loader, and helper threads pre-committed `4.3–5.8+ GB` of untouched `MEM_COMMIT` pages while `WorkingSet` stayed `~4.4 GB`, and `purge_decommits=0` (`MEM_RESET`) + `abandoned_page_purge=0` + `arena_purge_mult=10` kept transient multi-GB Workshop mod-loading allocations permanently billed against the Windows Commit Limit until `gfx_dx11.cpp:678` raised `0xE0D11001` (Windows Event 2004) on 16 GB RAM machines. Always configure `mimalloc` with `eager_commit=0`, `arena_eager_commit=0`, `purge_decommits=1` (`MEM_DECOMMIT`), `abandoned_page_purge=1`, and `arena_purge_mult=1` (never enable `mimalloc` v2.2.7's experimental `target_segments_per_thread` or `abandoned_reclaim_on_free`, which trigger unsafe cross-segment `mi_segment_force_abandon` during heavy multi-threaded loading), and allocate large per-thread scratch tables lazily via `std::unique_ptr` instead of static `thread_local` structs (which `ntdll!LdrpAllocateTls` eagerly commits for every audio/driver/OS thread in the process).
